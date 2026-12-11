#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""logos_shim.py —— 把 Tweak.xm 里的 Logos 指令展开成普通 ObjC++。

只支持本工程实际用到的子集（`%ctor`），够用来在没有 Theos/Logos 的环境里
（例如 Linux CI）构建真实的 arm64 iOS dylib。遇到不支持的指令会明确报错，
而不是静默产出错误代码。

用法： python tools/logos_shim.py src/Tweak.xm out/Tweak.mm
"""
import re
import sys


def expand(text):
    out = []
    used = []
    for lineno, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if stripped.startswith("%ctor"):
            used.append("%ctor")
            # 只把 `%ctor {` 换成构造函数签名；后面的 `}` 是源文件里原本就有的，
            # 千万不能再补一个（否则 extraneous closing brace）。
            out.append("__attribute__((constructor)) static void _bb_logos_ctor(void);")
            out.append("static void _bb_logos_ctor(void)")
            out.append("{")
            continue
        if stripped.startswith("%") and not stripped.startswith("%%"):
            raise SystemExit("logos_shim: 第 %d 行用了未支持的 Logos 指令：%s"
                             % (lineno, stripped.split()[0]))
        out.append(line)
    if used and out.count("{") != out.count("}"):
        raise SystemExit("logos_shim: 展开后大括号不平衡（{=%d, }=%d），请检查 Tweak.xm"
                         % (out.count("{"), out.count("}")))
    return "\n".join(out) + "\n", used


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        return 2
    src, dst = sys.argv[1], sys.argv[2]
    text = open(src, encoding="utf8").read()
    code, used = expand(text)
    header = ("// 由 tools/logos_shim.py 从 %s 生成（Logos 指令：%s）\n"
              "// 目的：在没有 Theos 的环境里也能得到等价的 C++ 构造函数。\n"
              % (src, ", ".join(sorted(set(used))) or "无"))
    open(dst, "w", encoding="utf8").write(header + code)
    print("logos_shim: %s → %s（指令：%s）" % (src, dst, ", ".join(sorted(set(used))) or "无"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
