#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""macho_sections.py —— 解析 Mach-O 段/节大小构成，用于对比原版与重建版的体积来源。"""
import struct
import sys


def parse(path):
    with open(path, "rb") as f:
        data = f.read()

    magic = struct.unpack("<I", data[:4])[0]
    if magic != 0xFEEDFACF:
        raise SystemExit(f"{path}: 不是 Mach-O 64 (magic=0x{magic:08X})")

    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    sections = []
    segs = []

    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd == 0x19:  # LC_SEGMENT_64
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("ascii", "replace")
            vmaddr, vmsize = struct.unpack("<QQ", data[off + 24:off + 40])
            fileoff, filesize = struct.unpack("<QQ", data[off + 40:off + 56])
            nsects = struct.unpack("<I", data[off + 64:off + 68])[0]
            segs.append((segname, fileoff, filesize, vmsize, nsects))
            soff = off + 72
            for _ in range(nsects):
                sname = data[soff:soff + 16].rstrip(b"\0").decode("ascii", "replace")
                sgname = data[soff + 16:soff + 32].rstrip(b"\0").decode("ascii", "replace")
                addr, size = struct.unpack("<QQ", data[soff + 32:soff + 48])
                sfileoff = struct.unpack("<I", data[soff + 48:soff + 52])[0]
                flags = struct.unpack("<I", data[soff + 64:soff + 68])[0]
                sections.append((sgname, sname, sfileoff, size, flags))
                soff += 80
        off += cmdsize
    return data, segs, sections


def main():
    if len(sys.argv) < 2:
        raise SystemExit("用法: macho_sections.py <dylib>")
    path = sys.argv[1]
    data, segs, sections = parse(path)
    total = len(data)

    print(f"文件: {path}")
    print(f"总大小: {total:,} bytes ({total/1024/1024:.2f} MB)")
    print()
    print("=== 段（LC_SEGMENT_64）===")
    print(f"{'segname':<16} {'fileoff':>12} {'filesize':>14} {'占比':>8}")
    for name, foff, fsize, vsize, n in sorted(segs, key=lambda x: -x[2]):
        pct = fsize / total * 100 if total else 0
        print(f"{name:<16} {foff:>12,} {fsize:>14,} {pct:>7.2f}%")
    print()
    print("=== 节（section）Top 30 ===")
    print(f"{'segment.section':<32} {'size':>14} {'占比':>8} {'filesize>0':>11}")
    for sg, sn, foff, size, flags in sorted(sections, key=lambda x: -x[3])[:30]:
        pct = size / total * 100 if total else 0
        zero = "ZEROFILL" if (flags & 0xFF) in (1, 12) else ""
        print(f"{sg + '.' + sn:<32} {size:>14,} {pct:>7.2f}% {zero:>11}")


if __name__ == "__main__":
    main()
