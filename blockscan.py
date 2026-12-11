#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""blockscan.py — 以「基本块」为单位模拟，还原密码池里的常量串。

dec.py 是从函数入口开始的，遇到 OLLVM 不透明谓词/异常路径会提前改道，导致
某些解密块跑不到。本脚本改为：
  1. capstone 反汇编每个函数，切基本块（分支目标 + 分支后一条为块首）；
  2. 只挑「块内出现 adrp+add/ldr 指向 __DATA」的块；
  3. 直接从块首开始模拟，块内直线执行完即收割 __DATA 差异。

输出仍为 decoded 三列格式：tag<TAB>va<TAB>string
"""
import os
import sys
import re
import io
import argparse
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb
import capstone
import numpy as np
import dec

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=BIN)
    ap.add_argument("--out", default=os.path.join(HERE, "analysis_blocks.txt"))
    ap.add_argument("--shard", default=None)
    ap.add_argument("--cap", type=int, default=60000)
    ap.add_argument("--maxblock", type=int, default=4000)
    a = ap.parse_args()

    m = bb.MachO(a.bin)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = False
    lo_d = m.segments["__DATA_CONST"][0]
    hi_d = m.segments["__DATA"][0] + m.segments["__DATA"][1]
    text = m.sect("__text")

    e = dec.Emu(m)
    lo, hi = e.lo, e.hi
    base_np = np.frombuffer(e.baseline, dtype=np.uint8)
    print("data region %#x..%#x" % (lo, hi), flush=True)

    # 1) 切块：先收集全部函数的块首与「块内含数据引用」的块
    jobs = []
    starts = m.function_starts
    if a.shard:
        i, n = (int(x) for x in a.shard.split("/"))
        starts = starts[i::n]
    for f in starts:
        end = m.func_end(f)
        if end - f > 0x30000:
            continue
        off = m.va_to_off(f)
        code = m.data[off:off + (end - f)]
        ins_list = []
        for ins in md.disasm(code, f):
            ins_list.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes))
        if not ins_list:
            continue
        # 分支目标
        targets, block_end = set(), set()
        for k, (adr, mn, op, _b) in enumerate(ins_list):
            if mn.startswith("b") or mn in ("cbz", "cbnz", "tbz", "tbnz", "ret", "br", "blr"):
                block_end.add(k)
                if "#" in op and mn != "br":
                    try:
                        targets.add(int(op.split("#")[-1], 16))
                    except ValueError:
                        pass
        block_starts = []
        for k, (adr, mn, op, _b) in enumerate(ins_list):
            if k == 0 or adr in targets or (k - 1) in block_end:
                block_starts.append(k)
        # 逐块看是否引用 __data
        adrp = {}
        idx_of = {adr: k for k, (adr, _m, _o, _b) in enumerate(ins_list)}
        cur_block = 0
        block_has_ref = collections.defaultdict(bool)
        block_refs = collections.defaultdict(set)
        for k, (adr, mn, op, _b) in enumerate(ins_list):
            while cur_block + 1 < len(block_starts) and block_starts[cur_block + 1] <= k:
                cur_block += 1
            if mn == "adrp":
                try:
                    reg, tgt = op.split(", ")
                    adrp[reg] = int(tgt.replace("#", ""), 16)
                except ValueError:
                    pass
                continue
            if mn in ("add", "ldr") and adrp:
                try:
                    parts = [p.strip() for p in op.split(",")]
                    if parts[1] in adrp:
                        imm = 0
                        if len(parts) > 2 and parts[2].startswith("#"):
                            imm = int(parts[2].replace("#", ""), 0)
                        else:
                            mem = parts[1]
                        base = adrp[parts[1]]
                        tgt = base + (imm * 8 if mn == "ldr" else imm)
                        if lo_d <= tgt < hi_d:
                            block_has_ref[cur_block] = True
                            block_refs[cur_block].add(tgt)
                except (ValueError, IndexError):
                    pass
        for bi, bk in enumerate(block_starts):
            if not block_has_ref.get(bi):
                continue
            if bi + 1 < len(block_starts):
                nb = block_starts[bi + 1]
            else:
                nb = len(ins_list)
            size = nb - bk
            if size > a.maxblock:
                continue
            jobs.append((f, ins_list[bk][0], size))
    print("blocks to emulate:", len(jobs), flush=True)

    # 2) 逐块模拟
    seen = {}
    out = []
    log = io.open(a.out, "w", encoding="utf8")

    def harvest(tag):
        cur = bytes(e.mu.mem_read(lo, hi - lo))
        arr = np.frombuffer(cur, dtype=np.uint8)
        diff = arr != base_np
        if not diff.any():
            return
        for off, s in dec.runs_of(cur, 4, 4096):
            if not diff[off:off + len(s)].all():
                continue
            if s in seen:
                continue
            seen[s] = (tag, lo + off)
            out.append((tag, lo + off, s))

    for k, (f, start, size) in enumerate(jobs):
        n = min(max(size * 12, 512), a.cap)
        e.run(start, count=n)
        harvest("%#x/%#x" % (f, start))
        if k % 100 == 0:
            for tag, va, s in out:
                log.write("%s\t%#x\t%s\n" % (tag, va, s))
            log.flush()
            out = []
            print("[%d/%d] strings=%d" % (k, len(jobs), len(seen)), flush=True)
    harvest("final")
    for tag, va, s in out:
        log.write("%s\t%#x\t%s\n" % (tag, va, s))
    log.close()
    print("TOTAL", len(seen))


if __name__ == "__main__":
    main()
