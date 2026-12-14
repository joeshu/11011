#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""imports_diff.py —— 对照两个 Mach-O 的导入符号（undefined symbols）：
原版依赖哪些系统 API，重建版是否覆盖。这是「功能是否等价」的硬指标，
比文件体积有意义得多。
"""
import struct
import sys


def imports(path):
    with open(path, "rb") as f:
        data = f.read()
    magic = struct.unpack("<I", data[:4])[0]
    if magic != 0xFEEDFACF:
        raise SystemExit(f"{path}: 不是 Mach-O 64")

    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    symtab = None
    dylibs = []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd == 0x2:
            symtab = struct.unpack("<IIII", data[off + 8:off + 24])
        elif cmd in (0xC, 0x8000001F, 0x18, 0x1F, 0x80000023):
            # LC_LOAD_DYLIB / LC_LOAD_WEAK_DYLIB / LC_REEXPORT_DYLIB /
            # LC_LOAD_UPWARD_DYLIB / LC_LAZY_LOAD_DYLIB
            nameoff = struct.unpack("<I", data[off + 8:off + 12])[0]
            s = off + nameoff
            e = data.index(b"\0", s)
            dylibs.append(data[s:e].decode("utf-8", "replace"))
        off += cmdsize

    if not symtab:
        return set(), dylibs
    symoff, nsyms, stroff, strsize = symtab
    out = set()
    for i in range(nsyms):
        e = symoff + i * 16
        strx, ntype = struct.unpack("<IB", data[e:e + 5])
        if (ntype & 0x0E) == 0x0:          # N_UNDF = 导入
            end = data.index(b"\0", stroff + strx)
            nm = data[stroff + strx:end].decode("ascii", "replace")
            if nm:
                out.add(nm)
    return out, dylibs


def main():
    a_path, b_path = sys.argv[1], sys.argv[2]
    a, a_libs = imports(a_path)
    b, b_libs = imports(b_path)

    print(f"{'':<12}{a_path}")
    print(f"  导入符号: {len(a):,}   依赖库: {len(a_libs)}")
    print(f"{'':<12}{b_path}")
    print(f"  导入符号: {len(b):,}   依赖库: {len(b_libs)}")

    only_a = sorted(a - b)
    only_b = sorted(b - a)
    both = a & b
    print(f"\n共同导入: {len(both):,}")
    print(f"仅原版有: {len(only_a):,}")
    print(f"仅重建版有: {len(only_b):,}")

    if only_a:
        print(f"\n--- 仅原版导入（重建版未使用，可能的功能缺口）---")
        for n in only_a[:120]:
            print(f"  {n}")

    if only_b:
        print(f"\n--- 仅重建版导入 ---")
        for n in only_b[:60]:
            print(f"  {n}")

    print(f"\n--- 依赖库对照 ---")
    sa, sb = set(a_libs), set(b_libs)
    print(f"仅原版: {sorted(sa - sb)}")
    print(f"仅重建版: {sorted(sb - sa)}")


if __name__ == "__main__":
    main()
