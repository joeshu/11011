#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""linkedit_full.py —— 精确拆 __LINKEDIT：解析 LC_DYLD_INFO_ONLY 全部十元组，
并找出「在 __LINKEDIT 段内但不被任何 LC 命令覆盖」的字节（未使用/填充/隐藏数据）。"""
import struct
import sys


def main():
    path = sys.argv[1]
    with open(path, "rb") as f:
        data = f.read()

    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    le_off = le_size = 0
    covers = []   # (name, off, size)

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd == 0x19:
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("ascii", "replace")
            if segname == "__LINKEDIT":
                le_off, le_size = struct.unpack("<QQ", data[off + 40:off + 56])
        elif cmd == 0x1D:      # LC_CODE_SIGNATURE
            do, ds = struct.unpack("<II", data[off + 8:off + 16])
            covers.append(("LC_CODE_SIGNATURE", do, ds))
        elif cmd == 0x26:      # LC_FUNCTION_STARTS
            do, ds = struct.unpack("<II", data[off + 8:off + 16])
            covers.append(("LC_FUNCTION_STARTS", do, ds))
        elif cmd == 0x29:      # LC_DATA_IN_CODE
            do, ds = struct.unpack("<II", data[off + 8:off + 16])
            if ds:
                covers.append(("LC_DATA_IN_CODE", do, ds))
        elif cmd == 0x80000034 or cmd == 0x80000033:   # LC_DYLD_INFO_ONLY / LC_DYLD_INFO
            f10 = struct.unpack("<" + "I" * 10, data[off + 8:off + 48])
            names = ["rebase", "bind", "weak_bind", "lazy_bind", "export"]
            for i, nm in enumerate(names):
                o, s = f10[i * 2], f10[i * 2 + 1]
                if s:
                    covers.append((f"DYLD_INFO.{nm}", o, s))
        elif cmd == 0x80000035:  # LC_DYLD_EXPORTS_TRIE
            do, ds = struct.unpack("<II", data[off + 8:off + 16])
            covers.append(("LC_DYLD_EXPORTS_TRIE", do, ds))
        elif cmd == 0x80000036:  # LC_DYLD_CHAINED_FIXUPS
            do, ds = struct.unpack("<II", data[off + 8:off + 16])
            covers.append(("LC_DYLD_CHAINED_FIXUPS", do, ds))
        elif cmd == 0x2:       # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack("<IIII", data[off + 8:off + 24])
            covers.append(("SYMTAB.nlist", symoff, nsyms * 16))
            covers.append(("SYMTAB.strtab", stroff, strsize))
        elif cmd == 0xB:       # LC_DYSYMTAB
            d = struct.unpack("<" + "I" * 18, data[off + 8:off + 80])
            # toc off/size, modtab, extrefsym, indirectsym, extrel, locrel
            for i, nm in enumerate(["toc", "modtab", "extrefsym", "indirectsym",
                                    "extrel", "locrel"]):
                o, s = d[6 + i * 2], d[7 + i * 2]
                if s:
                    covers.append((f"DYSYMTAB.{nm}", o, s))
        off += cmdsize

    print(f"=== {path} ===")
    print(f"__LINKEDIT: fileoff=0x{le_off:X} size={le_size:,} bytes ({le_size/1024/1024:.2f} MB)\n")

    covers.sort(key=lambda x: x[1])
    print(f"{'命令/表':<24} {'offset':>10} {'size':>12} {'占 LINKEDIT':>12}")
    used = 0
    for nm, o, s in covers:
        pct = s / le_size * 100 if le_size else 0
        print(f"{nm:<24} 0x{o:08X} {s:>12,} {pct:>11.2f}%")
        used += s
    print(f"\n合计被覆盖: {used:,} bytes ({used/le_size*100:.1f}%)")
    print(f"未覆盖:     {le_size - used:,} bytes ({(le_size-used)/le_size*100:.1f}%)")

    # 找空洞
    print(f"\n--- 未被任何 LC 命令覆盖的空洞 ---")
    cur = le_off
    holes = []
    for nm, o, s in covers:
        if o > cur:
            holes.append((cur, o - cur))
        cur = max(cur, o + s)
    if le_off + le_size > cur:
        holes.append((cur, le_off + le_size - cur))
    tot_hole = 0
    for o, s in sorted(holes, key=lambda x: -x[1])[:12]:
        print(f"  0x{o:08X} .. +{s:>10,} bytes  {data[o:o+16].hex()}")
        tot_hole += s
    print(f"  空洞合计: {tot_hole:,} bytes ({tot_hole/le_size*100:.1f}% of __LINKEDIT)")


if __name__ == "__main__":
    main()
