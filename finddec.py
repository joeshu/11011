#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""finddec.py — 静态定位 AIShield 的「逐字节展开」字符串解密块。

判定：某函数里出现 (adrp+add 解析到 __data) → ldrb [reg] 读密文，
      随后出现 strb 写回 __data/栈，并且函数内 eor/and/orr/bic 等字节运算密集。
输出：按函数统计 (读密文次数, 写次数, 算术密度)，供 dec.py 精准模拟。
"""
import os
import sys
import struct
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb
import capstone

BIN = r"D:\teng\BBTweak-2.2.1.dylib"


def main():
    m = bb.MachO(BIN)
    text = m.sect("__text")
    d = m.sect("__data")
    lo, hi = d.addr, d.addr + d.size
    dc = m.sect("__const", "__DATA_CONST")
    const_lo, const_hi = dc.addr, dc.addr + dc.size
    tlo, thi = text.addr, text.addr + text.size

    md = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
    md.skipdata = False

    stats = collections.defaultdict(lambda: {"ldrb": 0, "strb": 0, "alu": 0,
                                             "srcs": set(), "dsts": set()})
    adrp = {}
    base = {}          # reg -> 已解析的绝对地址（来自 adrp+add）
    pending = {}       # reg -> (adrp_page) 等待 add
    off = text.offset
    CH = 1 << 20
    while off < text.offset + text.size:
        raw = m.data[off:off + CH]
        addr = text.addr + (off - text.offset)
        for ins in md.disasm(raw, addr):
            a, mn, op = ins.address, ins.mnemonic, ins.op_str
            f = m.func_containing(a)
            if mn == "adrp":
                try:
                    reg, tgt = op.split(", ")
                    pending[reg] = int(tgt.replace("#", ""), 16)
                except Exception:
                    pending.clear()
                continue
            if mn in ("add", "sub") and pending:
                try:
                    parts = [p.strip() for p in op.split(",")]
                    if len(parts) == 3 and parts[1] in pending and parts[2].startswith("#"):
                        v = pending[parts[1]] + (int(parts[2][1:], 0) if mn == "add"
                                                 else -int(parts[2][1:], 0))
                        base[parts[0]] = v
                        continue
                except Exception:
                    pass
            if mn == "ldrb" or (mn == "ldr" and op.endswith(", w") is False and "w" == op.split(",")[-1].strip()[:1]):
                pass
            if mn == "ldrb":
                try:
                    mem = op.split("[")[1].split("]")[0]
                    rg = mem.split(",")[0]
                    s = base.get(rg)
                    if s is not None and lo <= s < hi and f:
                        stats[f]["ldrb"] += 1
                        stats[f]["srcs"].add(s)
                except Exception:
                    pass
            elif mn == "strb":
                try:
                    mem = op.split("[")[1].split("]")[0]
                    rg = mem.split(",")[0]
                    s = base.get(rg)
                    if f:
                        if s is not None and (lo <= s < hi or const_lo <= s < const_hi):
                            stats[f]["strb"] += 1
                            stats[f]["dsts"].add(s)
                        elif rg in ("sp", "wsp", "x29"):
                            stats[f]["strb"] += 1
                except Exception:
                    pass
            elif mn in ("eor", "orr", "and", "bic", "orr.b", "mvn", "eon", "bics"):
                if f:
                    stats[f]["alu"] += 1
            # 寄存器被覆盖时失效
            if mn in ("mov", "movz", "movk", "ldr", "ldp", "adrp"):
                try:
                    rg = op.split(",")[0].strip()
                    base.pop(rg, None)
                except Exception:
                    pass
        off += CH - (CH % 4)
    rows = []
    for f, st in stats.items():
        if st["ldrb"] >= 3 and st["strb"] >= 3:
            rows.append((st["ldrb"], st["strb"], st["alu"], f, len(st["srcs"])))
    rows.sort(reverse=True)
    print("candidates:", len(rows))
    out = []
    for ldrb, strb, alu, f, nsrc in rows[:400]:
        out.append("%#x\tldrb=%d\tstrb=%d\talu=%d\tsrcs=%d" % (f, ldrb, strb, alu, nsrc))
    print("\n".join(out[:80]))
    open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "dec_funcs.txt"),
         "w").write("\n".join("%#x" % r[3] for r in rows))


if __name__ == "__main__":
    main()
