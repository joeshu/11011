#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mkstr.py — 还原「用 movz/movk/strb 现场拼出来的字符串」。

AIShield 除逐字节加密常量外，还用第二种手法：**不走密文池**，而是
    movz w8, #0x6170 ; movk w8, #0x6c79, lsl #16 ; stur w8, [x29, #-0x70]
把 "payload" / "ret1" / "verified" 这类短串直接拼进栈槽。静态反汇编里只看到整数常量。

做法：按函数做轻量「栈槽字节」数据流，跟踪
  * movz/movn/movk/mov(orr wzr) 形成的立即数（含 lsl 移位）
  * sub/add/adrp 形成的栈基址别名（x29 → sp+N，中间寄存器继续传递）
  * strb/strh/str/w 写入的栈偏移 → 字节
**每次写入后立刻尝试从该位置向两侧取 NUL 结尾的可打印串**，因此同一个栈槽被复用
多次（ret1/ret2/ret3 都建在同一处）时每个版本都能抓到。

输出 analysis_mkstr.txt：func<TAB>slot<TAB>string
"""
import os
import sys
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb
import capstone

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
HERE = os.path.dirname(os.path.abspath(__file__))


def regnum(name):
    n = (name or "").strip()
    if not n:
        return None
    if n in ("wzr", "xzr"):
        return "zr"
    if n in ("sp", "wsp"):
        return "sp"
    if n == "fp":
        return "x29"
    if n == "lr":
        return "x30"
    if n[0] in "wx" and n[1:].isdigit():
        return "x" + n[1:]
    return n


def window_string(d, center, which=None, span=120, minlen=4):
    """从 center 附近取 NUL 结尾的可打印串（d 是 {offset: byte}）。"""
    res = []
    for lo in range(center - span, center + span):
        if lo - 1 in d and d[lo - 1] != 0:
            continue                      # 必须从串首开始
        buf = bytearray()
        p = lo
        ok = False
        while p < center + span:
            b = d.get(p)
            if b is None:
                break
            if b == 0:
                ok = True
                break
            buf.append(b)
            p += 1
        if ok and len(buf) >= minlen:
            try:
                s = bytes(buf).decode("ascii")
            except UnicodeDecodeError:
                continue
            if s.isprintable():
                res.append((lo, s))
    return res


def main():
    m = bb.MachO(BIN)
    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.detail = True
    ARM64_REG = capstone.arm64.ARM64_OP_REG
    ARM64_IMM = capstone.arm64.ARM64_OP_IMM
    ARM64_MEM = capstone.arm64.ARM64_OP_MEM

    starts = m.function_starts
    only = None
    if len(sys.argv) > 1:
        only = int(sys.argv[1], 16)
        starts = [only]
    out = open(os.path.join(HERE, "analysis_mkstr.txt"), "w", encoding="utf8")
    seen = set()
    total = 0
    for fi, f in enumerate(starts):
        end = m.func_end(f)
        if end - f > 0x30000:
            continue
        off = m.va_to_off(f)
        code = m.data[off:off + (end - f)]
        vals = {}
        bases = {"x29": ("fp", 0), "sp": ("sp", 0)}
        slots = collections.defaultdict(dict)

        def flush_at(which, key):
            nonlocal total
            d = slots[which]
            for lo, s in window_string(d, key, which):
                if s in seen:
                    continue
                seen.add(s)
                total += 1
                out.write("%#x\t%s%+#x\t%s\n" % (f, which, lo, s))

        def put(which, adr, val, width):
            d = slots[which]
            for i in range(width):
                d[adr + i] = (val >> (8 * i)) & 0xFF
            flush_at(which, adr)

        for ins in md.disasm(code, f):
            mn, ops = ins.mnemonic, ins.operands
            if mn in ("movz", "movn", "movk", "mov") and len(ops) >= 2 \
                    and ops[0].type == ARM64_REG:
                rd = regnum(ins.reg_name(ops[0].reg))
                if rd is None:
                    continue
                if ops[1].type == ARM64_IMM:
                    v = ops[1].imm & 0xFFFFFFFF
                    sh = ops[1].shift.value if ops[1].shift.type else 0
                    if mn == "movk":
                        old = vals[rd][0] if isinstance(vals.get(rd), tuple) else 0
                        v = (old & ~(0xFFFF << sh)) | ((v & 0xFFFF) << sh)
                    elif mn == "movn":
                        v = (~v) & 0xFFFFFFFF
                    else:
                        v = (v << sh) & 0xFFFFFFFF
                    vals[rd] = (v & 0xFFFFFFFF, 32)
                elif ops[1].type == ARM64_REG:
                    rs = regnum(ins.reg_name(ops[1].reg))
                    if isinstance(vals.get(rs), tuple):
                        vals[rd] = vals[rs]
                        bases.pop(rd, None)
                    elif rs in bases:
                        bases[rd] = bases[rs]        # 帧指针拷贝，例如 mov x29,x29
                        vals.pop(rd, None)
                    else:
                        vals.pop(rd, None)
                        bases.pop(rd, None)
                continue
            if mn in ("orr", "add", "sub") and len(ops) >= 3 and ops[0].type == ARM64_REG:
                rd = regnum(ins.reg_name(ops[0].reg))
                a = regnum(ins.reg_name(ops[1].reg)) if ops[1].type == ARM64_REG else None
                if ops[2].type == ARM64_IMM:
                    imm = ops[2].imm
                    sh = ops[2].shift.value if ops[2].shift.type else 0
                    if a == "zr" and mn == "orr":
                        vals[rd] = ((imm << sh) & 0xFFFFFFFF, 32)
                        continue
                    if a in bases and mn in ("add", "sub"):
                        which, bo = bases[a]
                        bases[rd] = (which, bo + ((imm << sh) if mn == "add" else -(imm << sh)))
                        continue
                    if isinstance(vals.get(a), tuple):
                        v = vals[a][0]
                        nv = ((v | (imm << sh)) if mn == "orr" else
                              (v + (imm << sh)) if mn == "add" else (v - (imm << sh))) & 0xFFFFFFFF
                        vals[rd] = (nv, 32)
                        continue
                vals.pop(rd, None)
                bases.pop(rd, None)
                continue
            if mn == "adrp" and ops and ops[0].type == ARM64_REG:
                rd = regnum(ins.reg_name(ops[0].reg))
                vals.pop(rd, None)
                bases.pop(rd, None)
                continue
            if mn in ("stp", "stnp", "ldp", "ldnp") and len(ops) >= 3 \
                    and ops[2].type == ARM64_MEM:
                if mn in ("ldp", "ldnp"):
                    continue
                mem = ops[2]
                baserg = regnum(ins.reg_name(mem.mem.base)) if mem.mem.base else None
                if baserg in bases:
                    which, bo = bases[baserg]
                    adr = bo + mem.mem.disp
                    for k in range(2):
                        if k >= len(ops) or ops[k].type != ARM64_REG:
                            continue
                        rname = ins.reg_name(ops[k].reg)
                        width = 8 if rname.startswith("x") else 4
                        rs = regnum(rname)
                        if rs == "zr":
                            put(which, adr + k * width, 0, width)
                        elif isinstance(vals.get(rs), tuple):
                            put(which, adr + k * width, vals[rs][0], width)
                continue
            if mn in ("strb", "sturb", "strh", "sturh", "str", "stur") \
                    and len(ops) >= 2 and ops[1].type == ARM64_MEM:
                mem = ops[1]
                baserg = regnum(ins.reg_name(mem.mem.base)) if mem.mem.base else None
                if baserg not in bases:
                    continue
                which, bo = bases[baserg]
                adr = bo + mem.mem.disp
                rname = ins.reg_name(ops[0].reg) if ops[0].type == ARM64_REG else ""
                width = 1 if mn in ("strb", "sturb") else 2 if mn in ("strh", "sturh") \
                    else (8 if rname.startswith("x") else 4)
                rs = regnum(rname)
                if rs == "zr":
                    put(which, adr, 0, width)
                elif isinstance(vals.get(rs), tuple):
                    put(which, adr, vals[rs][0], width)
                continue
            if ops and ops[0].type == ARM64_REG:
                rd = regnum(ins.reg_name(ops[0].reg))
                if rd and rd not in ("sp",) and \
                        not mn.startswith(("st", "b", "cb", "tb", "cmp", "tst",
                                           "ret", "nop", "dmb", "isb", "prf",
                                           "adr", "movz", "movk")):
                    vals.pop(rd, None)
                    bases.pop(rd, None)
        if fi % 2000 == 0:
            out.flush()
            print("[%d/%d] strings=%d" % (fi, len(starts), total), flush=True)
    out.close()
    print("TOTAL", total)


if __name__ == "__main__":
    main()
