#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""linkedit_probe.py —— 拆 __LINKEDIT 构成 + 检测 __text 内嵌数据块（VM 字节码/加密脚本）。

① LC_CODE_SIGNATURE / LC_FUNCTION_STARTS / LC_DATA_IN_CODE 等 linkedit 数据命令各占多少
② __text 按 4KB 分页熵值，找高熵页（非指令数据：VM 字节码、加密 blob、常量池）
"""
import math
import struct
import sys
from collections import Counter


def load(path):
    with open(path, "rb") as f:
        return f.read()


LCMDS = {
    0x1D: "LC_CODE_SIGNATURE",
    0x26: "LC_FUNCTION_STARTS",
    0x29: "LC_DATA_IN_CODE",
    0x2B: "LC_DYLIB_CODE_SIGN_DRS",
    0x80000033: "LC_DYLD_INFO",
    0x80000034: "LC_DYLD_INFO_ONLY",
    0x80000035: "LC_DYLD_EXPORTS_TRIE",
    0x80000036: "LC_DYLD_CHAINED_FIXUPS",
    0x2: "LC_SYMTAB",
    0xB: "LC_DYSYMTAB",
    0x80000028: "LC_MAIN",
}


def parse(data):
    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    segs, lc_entries = {}, []
    for _ in range(ncmds):
        cmd, cmdsize = struct.unpack("<II", data[off:off + 8])
        if cmd == 0x19:
            segname = data[off + 8:off + 24].rstrip(b"\0").decode("ascii", "replace")
            fileoff, filesize = struct.unpack("<QQ", data[off + 40:off + 56])
            nsects = struct.unpack("<I", data[off + 64:off + 68])[0]
            segs[segname] = {"fileoff": fileoff, "filesize": filesize, "sects": {}}
            soff = off + 72
            for _ in range(nsects):
                sname = data[soff:soff + 16].rstrip(b"\0").decode("ascii", "replace")
                size = struct.unpack("<Q", data[soff + 40:soff + 48])[0]
                sfileoff = struct.unpack("<I", data[soff + 48:soff + 52])[0]
                segs[segname]["sects"][sname] = {"fileoff": sfileoff, "size": size}
                soff += 80
        elif cmd in LCMDS and cmd != 0x2 and cmd != 0xB:
            if cmdsize >= 16:
                dataoff, datasize = struct.unpack("<II", data[off + 8:off + 16])
                lc_entries.append((LCMDS[cmd], dataoff, datasize))
        elif cmd == 0x2:
            symoff, nsyms, stroff, strsize = struct.unpack("<IIII", data[off + 8:off + 24])
            lc_entries.append(("LC_SYMTAB(nlist)", symoff, nsyms * 16))
            lc_entries.append(("LC_SYMTAB(strtab)", stroff, strsize))
        elif cmd == 0xB:
            lc_entries.append(("LC_DYSYMTAB", 0, 0))
        off += cmdsize
    return segs, lc_entries


def entropy(b):
    if not b:
        return 0.0
    c = Counter(b)
    n = len(b)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def main():
    path = sys.argv[1]
    data = load(path)
    segs, lc_entries = parse(data)
    total = len(data)

    print(f"=== {path} ({total/1024/1024:.2f} MB) ===")
    print(f"\n--- __LINKEDIT 构成（段 {segs.get('__LINKEDIT',{}).get('filesize',0):,} bytes）---")
    for name, off, size in sorted(lc_entries, key=lambda x: -x[2]):
        pct = size / total * 100 if total else 0
        print(f"  {name:<28} {size:>12,} bytes  {pct:>6.2f}%")

    # __text 分页熵
    text = segs["__TEXT"]["sects"].get("__text")
    if not text:
        return
    tstart, tsize = text["fileoff"], text["size"]
    blob = data[tstart:tstart + tsize]
    PAGE = 4096
    pages = [blob[i:i + PAGE] for i in range(0, len(blob), PAGE)]
    ents = [(i, entropy(p), p) for i, p in enumerate(pages)]
    print(f"\n--- __text 分页熵（{len(pages):,} 页 × 4KB）---")
    print(f"  平均熵: {sum(e for _, e, _ in ents)/len(ents):.4f} bits/byte")

    # 高熵页 = 疑似加密 blob / 压缩数据（>7.2 接近随机）
    hi = [(i, e) for i, e, _ in ents if e > 7.2]
    lo = [(i, e) for i, e, _ in ents if e < 4.0]
    print(f"  高熵页 (>7.2, 疑似加密/压缩数据): {len(hi):,} 页 = {len(hi)*PAGE:,} bytes ({len(hi)*PAGE/tsize*100:.1f}%)")
    print(f"  低熵页 (<4.0, 疑似指令/大量重复): {len(lo):,} 页 = {len(lo)*PAGE:,} bytes ({len(lo)*PAGE/tsize*100:.1f}%)")

    # 连续高熵区间（长 blob）
    runs, cur = [], None
    for i, e in [(i, e) for i, e, _ in ents]:
        if e > 7.2:
            if cur is None:
                cur = [i, i]
            else:
                cur[1] = i
        else:
            if cur is not None:
                runs.append(tuple(cur))
                cur = None
    if cur:
        runs.append(tuple(cur))
    big = [(a, b) for a, b in runs if (b - a + 1) * PAGE >= 16384]
    print(f"\n  连续高熵区间 (>=16KB): {len(big)} 段")
    for a, b in sorted(big, key=lambda x: -(x[1] - x[0]))[:10]:
        print(f"    __text+0x{a*PAGE:08X} .. +0x{(b+1)*PAGE:08X}  ({(b-a+1)*PAGE:,} bytes, 熵 {sum(e for i,e,_ in ents if a<=i<=b)/(b-a+1):.3f})")


if __name__ == "__main__":
    main()
