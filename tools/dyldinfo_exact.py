#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""dyldinfo_exact.py —— 精确读 LC_DYLD_INFO_ONLY 的 10 元组（rebase/bind/weak/lazy/export），
并对每块做熵与 opcode 识别，判断 __LINKEDIT 未引用区到底是什么。"""
import math
import struct
import sys
from collections import Counter


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()

    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd in (0x80000034, 0x80000033):
            tag = "LC_DYLD_INFO_ONLY" if cmd == 0x80000034 else "LC_DYLD_INFO"
            f10 = struct.unpack("<" + "I" * 10, data[off + 8:off + 48])
            print(f"=== {tag} ===")
            names = ["rebase", "bind", "weak_bind", "lazy_bind", "export"]
            blocks = []
            for i, nm in enumerate(names):
                o, s = f10[i * 2], f10[i * 2 + 1]
                print(f"  {nm:<10} offset=0x{o:08X}  size={s:>10,}")
                if s:
                    blocks.append((nm, o, s))
            print()
            for nm, o, s in blocks:
                b = data[o:o + s]
                print(f"--- {nm}: {s:,} bytes, 熵 {entropy(b):.3f}")
                print(f"    首 32B: {b[:32].hex()}")
                # rebase opcode 统计
                if nm == "rebase":
                    c = Counter(b)
                    print(f"    字节分布 top5: {[(hex(k), v) for k, v in c.most_common(5)]}")
            # 找 bind 区之后到 CODE_SIGNATURE 之间的未引用空间
            print()
        off += cmdsize

    # 再定位 __LINKEDIT 与 FUNCTION_STARTS / CODE_SIGNATURE，算中间空隙
    off = 32
    le = None
    fs = cs = None
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd == 0x19:
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("ascii", "replace")
            if segname == "__LINKEDIT":
                le = struct.unpack("<QQ", data[off + 40:off + 56])
        elif cmd == 0x26:
            fs = struct.unpack("<II", data[off + 8:off + 16])
        elif cmd == 0x1D:
            cs = struct.unpack("<II", data[off + 8:off + 16])
        off += cmdsize

    print(f"=== __LINKEDIT 布局 ===")
    print(f"  段起始: 0x{le[0]:08X}  大小: {le[1]:,}")
    print(f"  FUNCTION_STARTS: 0x{fs[0]:08X} size={fs[1]:,}")
    print(f"  CODE_SIGNATURE : 0x{cs[0]:08X} size={cs[1]:,}")
    if fs:
        gap_start = le[0] + 16184 + 8   # rebase + weak_bind 之后
        gap_size = fs[0] - gap_start
        print(f"\n  rebase 结束(0x{gap_start:08X}) → FUNCTION_STARTS(0x{fs[0]:08X}) 之间: {gap_size:,} bytes ({gap_size/1024/1024:.2f} MB)")
        g = data[gap_start:fs[0]]
        print(f"    熵: {entropy(g):.3f}")
        print(f"    首 48B: {g[:48].hex()}")
        print(f"    末 48B: {g[-48:].hex()}")
        # 判断是否是连续 bind opcode 流：查 BIND_OPCODE_DONE(0x00) 与 SET_DYLIB_ORDINAL_IMM(0x10-0x2F)
        c = Counter(g)
        done = c.get(0x00, 0)
        print(f"    0x00 字节数: {done:,}  (bind opcode 里 DONE 分隔符)")
        print(f"    字节类型数: {len(c)}")


if __name__ == "__main__":
    main()
