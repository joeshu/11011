#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""makefile_check.py —— 检查 Makefile 的文件列表与 src/ 实际文件是否一致。

漏文件 / 多文件（写了但不存在）都会让 `make package` 在 Theos 里报奇怪的错，
所以单列一条检查。
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
MK = os.path.join(SRC, "Makefile")


def main():
    txt = open(MK, encoding="utf8").read()
    m = re.search(r"BBTweak_FILES\s*=\s*(.*?)\n\n", txt, re.S)
    if not m:
        print("❌ 找不到 BBTweak_FILES")
        return 1

    raw = m.group(1)
    # 处理行尾反斜杠续行
    joined = re.sub(r"\\\s*\n", " ", raw)
    listed = [x.strip() for x in joined.split() if x.strip()]

    actual = set()
    for dp, _dn, fn in os.walk(SRC):
        if os.path.relpath(dp, SRC).startswith("include"):
            continue
        for f in fn:
            if f.endswith((".c", ".cc", ".cpp", ".m", ".mm", ".xm")):
                actual.add(f)

    listed_set = set(listed)
    missing = sorted(actual - listed_set)        # 文件存在但没编
    ghost = sorted(listed_set - actual)          # 列了但文件不存在
    dup = sorted({x for x in listed if listed.count(x) > 1})

    print("Makefile 列出 %d 个；src/ 实际 %d 个" % (len(listed), len(actual)))
    if missing:
        print("❌ 漏编（存在但未加入 FILES）：", ", ".join(missing))
    if ghost:
        print("❌ 幽灵条目（FILES 里有、文件不存在）：", ", ".join(ghost))
    if dup:
        print("❌ 重复条目：", ", ".join(dup))
    if not (missing or ghost or dup):
        print("✅ 文件列表与 src/ 一致")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
