#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""usage.py — 把「已解密字符串」与「引用它的代码」对上号。

解密出来的串落在 __DATA 的固定 VA 上，运行时被 adrp+add 取地址使用；因此对每个
解密串做一次 xref 扫描，就能知道它被哪些函数、在哪条指令上使用 —— 这是把
"字符串清单" 变成 "源码结构" 的关键一步。

输出 usage_map.txt：string<TAB>va<TAB>func<TAB>site<TAB>上下文
"""
import os
import sys
import io
import collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import bb

BIN = r"D:\teng\BBTweak-2.2.1.dylib"
HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    m = bb.MachO(BIN)
    xr = m.build_xrefs()
    md = bb.make_disassembler(m)
    rows = []
    for line in io.open(os.path.join(HERE, "analysis_decoded_final.txt"), encoding="utf8"):
        tag, va, s = line.rstrip("\n").split("\t", 2)
        rows.append((int(va, 16), s))
    out = io.open(os.path.join(HERE, "usage_map.txt"), "w", encoding="utf8")
    byfunc = collections.defaultdict(list)
    nhit = 0
    for va, s in rows:
        sites = xr.get(va, [])
        for site in sites:
            f = m.func_containing(site)
            byfunc[f].append((site, s))
            nhit += 1
    for f in sorted(byfunc):
        out.write("\n=== func %#x (%d strings)\n" % (f, len(byfunc[f])))
        for site, s in byfunc[f][:40]:
            out.write("  %#x  %s\n" % (site, s))
    out.close()
    print("strings:", len(rows), "sites:", nhit, "funcs:", len(byfunc))
    top = sorted(byfunc.items(), key=lambda kv: -len(kv[1]))[:20]
    for f, v in top:
        print("  %#x  %d" % (f, len(v)))


if __name__ == "__main__":
    main()
