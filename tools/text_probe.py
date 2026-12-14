#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""text_probe.py —— 探原版 __text 的膨胀来源：
① 从 __LINKEDIT 的 LC_SYMTAB / LC_DYSYMTAB 统计函数符号数量
② 统计 __text 里可疑的 OLLVM 平坦化特征（br xN 间接跳转 / 相同块重复率）
③ 统计 VM 解释器特征（大 switch 分发表 / 连续 br 到同一寄存器）
"""
import struct
import sys
from collections import Counter


def load(path):
    with open(path, "rb") as f:
        return f.read()


def parse_segments(data):
    ncmds = struct.unpack("<I", data[16:20])[0]
    off = 32
    segs, symtab, dysymtab = {}, None, None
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
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack("<IIII", data[off + 8:off + 24])
            symtab = (symoff, nsyms, stroff, strsize)
        elif cmd == 0xB:  # LC_DYSYMTAB
            dysymtab = struct.unpack("<" + "I" * 18, data[off + 8:off + 80])
        off += cmdsize
    return segs, symtab, dysymtab


def main():
    path = sys.argv[1]
    data = load(path)
    segs, symtab, dysymtab = parse_segments(data)

    print(f"=== {path} ===")
    text = segs["__TEXT"]["sects"].get("__text")
    if not text:
        raise SystemExit("没有 __text")
    tstart, tsize = text["fileoff"], text["size"]
    blob = data[tstart:tstart + tsize]
    print(f"__text: {tsize:,} bytes ({tsize/1024/1024:.2f} MB)")

    # ---- 符号表
    if symtab:
        symoff, nsyms, stroff, strsize = symtab
        print(f"\n符号表: {nsyms:,} 个符号, 字符串表 {strsize:,} bytes")
        types = Counter()
        names = []
        for i in range(min(nsyms, 400000)):
            e = symoff + i * 16
            strx, ntype, sect, desc, value = struct.unpack("<IBBHQ", data[e:e + 16])
            types[ntype & 0x0E] += 1
            if (ntype & 0x0E) == 0x0E and (ntype & 0x01):  # N_SECT | N_EXT
                nend = data.index(b"\0", stroff + strx)
                names.append(data[stroff + strx:nend].decode("ascii", "replace"))
        kind = {0x0: "N_UNDF", 0x2: "N_ABS", 0xA: "N_INDR", 0xE: "N_SECT"}
        for k, v in types.most_common():
            print(f"  {kind.get(k, hex(k)):<8} {v:>8,}")
        print(f"\n定义的函数/数据符号（N_SECT|N_EXT）: {len(names):,}")
        print("  样例:", ", ".join(names[:8]))

    # ---- OLLVM 平坦化特征：br 间接跳转密度
    # arm64: br Xn = 0xD61F0000 | (n<<5) ; bti 相关; cbz/cbnz
    br_cnt = 0
    b_cnt = 0
    ret_cnt = 0
    for i in range(0, len(blob) - 4, 4):
        w = struct.unpack_from("<I", blob, i)[0]
        if (w & 0xFFFFFC1F) == 0xD61F0000:
            br_cnt += 1
        elif (w & 0xFC000000) == 0x14000000:
            b_cnt += 1
        elif w == 0xD65F03C0:
            ret_cnt += 1
    print(f"\n=== __text 指令特征 ===")
    print(f"  br Xn（间接跳转/平坦化分发）: {br_cnt:,}")
    print(f"  b  （直接跳转）            : {b_cnt:,}")
    print(f"  ret                        : {ret_cnt:,}")
    est = br_cnt + b_cnt + ret_cnt
    print(f"  估算基本块边界数: {est:,}")

    # ---- 4 字节块重复率（平坦化会造出大量结构相同的状态机块）
    CH = 16
    chunks = Counter()
    for i in range(0, len(blob) - CH, CH):
        chunks[blob[i:i + CH]] += 1
    dup = sum(c - 1 for c in chunks.values() if c > 1)
    print(f"\n=== 16 字节块重复率 ===")
    print(f"  总块数: {len(blob)//CH:,}")
    print(f"  唯一块: {len(chunks):,}")
    print(f"  重复块数: {dup:,} ({dup/(len(blob)//CH)*100:.1f}%)")
    top = chunks.most_common(3)
    for c, n in top:
        print(f"  最高频块 x{n}: {c.hex()}")


if __name__ == "__main__":
    main()
