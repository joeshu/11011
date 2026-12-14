#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""hole_probe.py —— 检查 __LINKEDIT 里那段不被任何 LC 命令引用的 2.67MB 是什么：
熵值、字节分布、是否有结构（4/8 字节对齐的递增表 = 指针/偏移表）、
是否可解释为 arm64 指令、是否像 bind opcodes。
"""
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


def is_arm64_stream(b, step=4):
    """统计能被解释为合法 arm64 指令的比例（粗略：高 8 位不等于 0xFF 的连续、
    且存在合理比例的 stp/ldp/mov/bl/ret）。"""
    total = len(b) // step
    if total == 0:
        return 0.0
    ok = 0
    for i in range(0, total * step, step):
        w = struct.unpack_from("<I", b, i)[0]
        # 粗判：非 0、非全 1、且不是明显的数据模式
        if w != 0 and w != 0xFFFFFFFF and (w >> 24) not in (0xFF,):
            ok += 1
    return ok / total


def main():
    path = sys.argv[1]
    start = int(sys.argv[2], 0)
    size = int(sys.argv[3], 0)
    with open(path, "rb") as f:
        f.seek(start)
        blob = f.read(size)

    print(f"区间 0x{start:08X} .. 0x{start+size:08X}  ({size:,} bytes, {size/1024/1024:.2f} MB)")
    print(f"熵: {entropy(blob):.4f} bits/byte")
    print(f"首 64 字节: {blob[:64].hex()}")
    print(f"末 64 字节: {blob[-64:].hex()}")

    # 4KB 分页熵分布
    PAGE = 4096
    pages = [blob[i:i + PAGE] for i in range(0, len(blob) - PAGE + 1, PAGE)]
    ents = [entropy(p) for p in pages]
    ents.sort()
    print(f"\n分页 ({len(pages):,} 页) 熵: min={ents[0]:.3f} "
          f"median={ents[len(ents)//2]:.3f} max={ents[-1]:.3f} mean={sum(ents)/len(ents):.3f}")
    hi = sum(1 for e in ents if e > 7.5)
    mid = sum(1 for e in ents if 6.0 <= e <= 7.5)
    lo = sum(1 for e in ents if e < 6.0)
    print(f"  >7.5 (接近随机/加密): {hi:,} 页 ({hi/len(pages)*100:.1f}%)")
    print(f"  6.0-7.5 (压缩/opcode): {mid:,} 页 ({mid/len(pages)*100:.1f}%)")
    print(f"  <6.0 (结构化数据)    : {lo:,} 页 ({lo/len(pages)*100:.1f}%)")

    # 首部按 4 字节读，看是否递增（偏移表特征）
    print(f"\n前 32 个 uint32:")
    for i in range(0, min(128, len(blob)), 4):
        print(f"  0x{start+i:08X}: 0x{struct.unpack_from('<I', blob, i)[0]:08X}", end="")
        if (i // 4) % 4 == 3:
            print()
    print()

    # 是否像 dyld bind opcodes（首字节是 opcode）
    op = blob[0]
    print(f"\n首字节 0x{op:02X} → dyld bind opcode "
          f"{'BIND_OPCODE_DONE(0x00)' if op==0 else 'SET_SYMBOL_TRAILING_FLAGS(0x40)' if op==0x40 else '其它/非 opcode'}")

    # 相邻 8 字节差分是否单调（指针表）
    vals = [struct.unpack_from("<Q", blob, i)[0] for i in range(0, min(65536, len(blob)) - 8, 8)]
    inc = sum(1 for a, b in zip(vals, vals[1:]) if b > a)
    print(f"前 8192 个 uint64 中递增比例: {inc/len(vals)*100:.1f}%  "
          f"({'像偏移表' if inc/len(vals) > 0.5 else '不像有序表'})")

    # arm64 可解释性
    print(f"\n当作 arm64 指令可解释率 (粗判): {is_arm64_stream(blob)*100:.1f}%")


if __name__ == "__main__":
    main()
