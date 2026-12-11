#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dec.py — 用 Unicorn 模拟 ARM64 执行，把 AIShield「逐字节展开」的字符串解密块跑出来。

原理
----
AIShield 把每个常量字符串编译成一段**直线展开**代码：读取 __data 里的密文逐字节
做混淆变换（bit 翻转 / MBA 算术 / XOR）后 strb 写回 __data 的另一处或栈上。
因此从「引用 __data 的候选函数」入口开始模拟，跑完比对 __data 差异，就能拿到明文，
完全不需要还原每字节的变换式。

用法
----
  python dec.py --probe 0xADDR --count N   # 单函数调试
  python dec.py --all --shard 0/8 --out shard0.txt
  python dec.py --merge shard*.txt --out decoded.txt
"""
import os
import sys
import json
import struct
import argparse
import re
import io
import glob

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb
import numpy as np

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
HERE = os.path.dirname(os.path.abspath(__file__))

STACK_BASE = 0x7000000000
STACK_SIZE = 0x200000
STUB_BASE = 0x8000000000
STUB_SIZE = 0x100000
DATA_BASE = 0x8001000000
DATA_SIZE = 0x200000
HEAP_BASE = 0x9000000000
HEAP_SIZE = 0x4000000

DATA_ONLY_PREFIX = (
    "___stack_chk_guard", "_NDR_record", "__objc_empty_cache", "_kSec",
    "_UIWindowLevel", "_NSLocalized", "__NSConcreteGlobalBlock",
    "__NSConcreteStackBlock", "_OBJC_CLASS_", "_OBJC_METACLASS_",
    "_OBJC_EHTYPE_", "_OBJC_PROTOCOL_", "__ZTV", "__ZTI", "__ZTS",
    "_UIWindowDidBecome", "_kCF",
)
RET_ONE = ("___cxa_guard_acquire", "_os_variant", "_SecItemCopyMatching",
           "_SecRandomCopyBytes")


class Emu:
    def __init__(self, m):
        import unicorn
        from unicorn import (Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE,
                             UC_HOOK_MEM_WRITE)
        from unicorn.arm64_const import (UC_ARM64_REG_SP, UC_ARM64_REG_LR,
                                        UC_ARM64_REG_PC, UC_ARM64_REG_X0)
        self.reg = (UC_ARM64_REG_SP, UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_X0)
        self.m = m
        mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.mu = mu
        total = 0
        for (vm, vs, fo, fs, _a, _b) in m.segments.values():
            total = max(total, vm + vs)
        total = (total + 0xFFF) & ~0xFFF
        mu.mem_map(0, total)
        for name, (vm, vs, fo, fs, _a, _b) in m.segments.items():
            if fs:
                mu.mem_write(vm, m.data[fo:fo + fs])
        mu.mem_map(STACK_BASE, STACK_SIZE)
        mu.mem_map(STUB_BASE, STUB_SIZE)
        mu.mem_map(DATA_BASE, DATA_SIZE)
        mu.mem_map(HEAP_BASE, HEAP_SIZE)
        self.codes, self.c2s = {}, {}
        i = d = 0
        for got, sym in sorted(m.binds.items()):
            if any(sym.startswith(p) for p in DATA_ONLY_PREFIX):
                a = DATA_BASE + d * 16
                d += 1
                val = 0x9E3779B97F4A7C15 if "stack_chk_guard" in sym else a + 8
                mu.mem_write(a, struct.pack("<Q", val))
                mu.mem_write(got, struct.pack("<Q", a))
            else:
                if sym in self.codes:
                    a = self.codes[sym]
                else:
                    a = STUB_BASE + i * 16
                    i += 1
                    self.codes[sym] = a
                    self.c2s[a] = sym
                    mu.mem_write(a, struct.pack("<I", 0xD65F03C0))     # ret
                mu.mem_write(got, struct.pack("<Q", a))
        self.stub_count = i
        # 应用 rebase：把 __DATA/__DATA_CONST 里被 chained-fixup 编码的指针
        # 还原成真实地址，否则 selref/classref/cstring 指针在模拟器里全是乱值。
        for slot, target in m.rebases.items():
            try:
                mu.mem_write(slot, struct.pack("<Q", target))
            except Exception:
                pass
        self.calls = []
        self.heap_ptr = HEAP_BASE
        mu.hook_add(UC_HOOK_CODE, self._hook_code, None, STUB_BASE,
                    STUB_BASE + STUB_SIZE - 1)
        # 记录数据区基线（含 __DATA_CONST 与 __bss 零填充部分）
        dc = m.sect("__const", "__DATA_CONST")
        self.lo = dc.addr
        self.hi = m.segments["__DATA"][0] + m.segments["__DATA"][1]
        self.baseline = bytes(mu.mem_read(self.lo, self.hi - self.lo))

    def _hook_code(self, uc, address, size, ud):
        sym = self.c2s.get(address)
        if sym is None:
            return
        self.calls.append(sym)
        X0 = self.reg[3]
        if any(k in sym for k in ("malloc", "calloc", "Znwm", "Znam", "realloc",
                                  "allocate")):
            p = self.heap_ptr
            self.heap_ptr += 0x2000
            if self.heap_ptr > HEAP_BASE + HEAP_SIZE - 0x2000:
                self.heap_ptr = HEAP_BASE
            try:
                uc.mem_write(p, b"\x00" * 0x2000)
            except Exception:
                p = HEAP_BASE
            uc.reg_write(X0, p)
        elif any(sym.startswith(k) or k in sym for k in RET_ONE):
            uc.reg_write(X0, 1)
        elif "guard_release" in sym or "atexit" in sym:
            uc.reg_write(X0, 0)
        else:
            uc.reg_write(X0, 0)
        uc.reg_write(self.reg[2], uc.reg_read(self.reg[1]))

    def _hook_write(self, uc, access, address, size, value, ud):
        self.stack_writes.append(address)

    def run(self, entry, count=300000, x0=0):
        from unicorn import UcError
        UC_SP, UC_LR, UC_PC, X0 = self.reg
        self.stack_writes = []
        self.calls = []
        self.mu.reg_write(UC_SP, STACK_BASE + STACK_SIZE - 0x1000)
        self.mu.reg_write(UC_LR, 0xDEAD0000)
        for r in range(0, 8):
            self.mu.reg_write(X0 + r, 0)
        self.mu.reg_write(X0, x0)
        try:
            self.mu.emu_start(entry, 0xDEAD0000, count=count)
            return None
        except UcError as e:
            return str(e)
        except Exception as e:
            return repr(e)


def runs_of(buf, smin=4, smax=4096):
    """返回 buf 中所有 (off, str)：可打印、以 \\0 结尾。"""
    for mm in re.finditer(rb"[\x20-\x7e]{%d,%d}\x00" % (smin, smax), buf):
        yield mm.start(), mm.group()[:-1].decode("ascii")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=BIN)
    ap.add_argument("--probe", default=None)
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--out", default=os.path.join(HERE, "analysis_decoded.txt"))
    ap.add_argument("--limit", type=int, default=0)
    ap.add_argument("--count", type=int, default=300000)
    ap.add_argument("--shard", default=None)
    ap.add_argument("--extra", default=None, help="额外入口函数文件")
    ap.add_argument("--merge", nargs="*", default=None)
    ap.add_argument("--scanstack", action="store_true")
    ap.add_argument("--sweepall", action="store_true", help="对所有函数入口逐个模拟")
    a = ap.parse_args()

    if a.merge:
        seen = {}
        for p in a.merge:
            for line in io.open(p, encoding="utf8"):
                t, v, s = line.rstrip("\n").split("\t", 2)
                if s not in seen:
                    seen[s] = (t, int(v, 16))
        with io.open(a.out, "w", encoding="utf8") as f:
            for s in sorted(seen, key=lambda x: seen[x][1]):
                f.write("%s\t%#x\t%s\n" % (seen[s][0], seen[s][1], s))
        print("merged", len(seen), "->", a.out)
        return

    m = bb.MachO(a.bin)
    d = m.sect("__data")
    print("__data = %#x..%#x size=%#x" % (d.addr, d.addr + d.size, d.size), flush=True)

    xr = m.build_xrefs()
    cand = set()
    lo_d, hi_d = m.segments["__DATA_CONST"][0], \
        m.segments["__DATA"][0] + m.segments["__DATA"][1]
    for tgt, sites in xr.items():
        if lo_d <= tgt < hi_d:
            for s in sites:
                f = m.func_containing(s)
                if f:
                    cand.add(f)
    cand = sorted(cand)
    print("candidate funcs:", len(cand), flush=True)

    e = Emu(m)
    print("stubs=%d region=%#x..%#x" % (e.stub_count, e.lo, e.hi), flush=True)
    lo, hi = e.lo, e.hi
    orig_np = np.frombuffer(e.baseline, dtype=np.uint8)
    seen = {}
    out = []

    def harvest(tag):
        cur = bytes(e.mu.mem_read(lo, hi - lo))
        arr = np.frombuffer(cur, dtype=np.uint8)
        diff = arr != orig_np
        if not diff.any():
            return
        # 只接受「整段都被改写 + 以 \0 结尾」的可打印串
        for off, s in runs_of(cur, 4, 4096):
            if not diff[off:off + len(s)].all():
                continue
            if s in seen:
                continue
            seen[s] = (tag, lo + off)
            out.append((tag, lo + off, s))

    def harvest_stack(tag):
        base = STACK_BASE + STACK_SIZE - 0x10000
        cur = bytes(e.mu.mem_read(base, 0x10000))
        for off, s in runs_of(cur, 5, 512):
            if s in seen:
                continue
            seen[s] = (tag, base + off)
            out.append((tag + "/stk", base + off, s))

    if a.probe:
        f = int(a.probe, 16)
        err = e.run(f, a.count)
        print("err:", err, "calls:", len(e.calls), flush=True)
        print("imports:", sorted(set(e.calls))[:30])
        harvest(hex(f))
        for tag, va, s in out:
            print("%s\t%#x\t%s" % (tag, va, s))
        return

    todo = list(cand)
    if a.sweepall:
        todo = list(m.function_starts)
    if a.extra:
        todo += [int(x.strip(), 16) for x in io.open(a.extra) if x.strip()]
    if a.shard:
        i, n = (int(x) for x in a.shard.split("/"))
        todo = todo[i::n]
    if a.limit:
        todo = todo[:a.limit]
    log = io.open(a.out, "w", encoding="utf8")
    for k, f in enumerate(todo):
        e.run(f, a.count)
        harvest(hex(f))
        if a.scanstack:
            harvest_stack(hex(f))
        if k % 20 == 0:
            for tag, va, s in out[-200:]:
                log.write("%s\t%#x\t%s\n" % (tag, va, s))
            log.flush()
            del out[:-200]
            print("[%d/%d] %#x strings=%d" % (k, len(todo), f, len(seen)), flush=True)
    harvest("final")
    for tag, va, s in out:
        log.write("%s\t%#x\t%s\n" % (tag, va, s))
    log.close()
    print("TOTAL", len(seen))


if __name__ == "__main__":
    main()
