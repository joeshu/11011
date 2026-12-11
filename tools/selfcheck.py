#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""selfcheck.py —— 对 src/ 做静态自检（没有 iOS SDK 时的替代手段）。

检查项（都是"真编不过"的硬错误）：
 1. 文件类型 vs 内容：.cpp/.c 里出现 ObjC 语法（@interface/@implementation/@autoreleasepool/
    @try/@"..."）→ 必须改 .mm，否则 clang 直接报错。
 2. 括号/大括号/方括号平衡（跳过字符串与注释）。
 3. @interface/@implementation 与 @end 配对。
 4. 每个 .m/.mm 的 `#import "xxx.h"` 是否真存在。
 5. 跨文件使用的 bb_* / shield::* 符号：是否在 include/ 里声明、是否在某处定义。
 6. 头文件里声明的方法/函数是否都有实现（按名字粗匹配）。
 7. 重复的 C 符号定义（同一符号在两个 .c/.cpp/.mm 里各定义一次）。

用法： python tools/selfcheck.py [src_dir]
"""
import os
import re
import sys
import collections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "src")

OBJC_RE = re.compile(r"@(interface|implementation|protocol|end|autoreleasepool|try|catch|"
                     r"finally|synchronize|selector|encode|synthesize|dynamic|property|"
                     r"class|public|private|protected|optional|required)\b")
OBJC_STRING = re.compile(r'@"(?:[^"\\]|\\.)*"')


def strip_code(text):
    """去掉注释与字符串，用于括号平衡检查。"""
    out = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        elif c == '"':
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == '"':
                    i += 1
                    break
                i += 1
        elif c == "'":
            i += 1
            while i < n:
                if text[i] == "\\":
                    i += 2
                    continue
                if text[i] == "'":
                    i += 1
                    break
                i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def main():
    files = []
    for dp, _dn, fn in os.walk(SRC):
        for f in fn:
            if f.endswith((".c", ".cc", ".cpp", ".m", ".mm", ".h", ".hpp", ".xm")):
                files.append(os.path.join(dp, f))
    files.sort()
    problems = []
    notes = []

    # ---- 1. 文件类型 vs 内容
    OBJC_HEADERS = ("Foundation/Foundation.h", "UIKit/UIKit.h", "objc/runtime.h",
                    "BBInternal.h", "BBTweak.h", "ShieldRuntime.h")
    for p in files:
        ext = os.path.splitext(p)[1]
        txt = open(p, encoding="utf8").read()
        has_objc = bool(OBJC_RE.search(txt) or OBJC_STRING.search(txt))
        if ext in (".c", ".cc", ".cpp") and has_objc:
            problems.append(("EXT", p, "含 ObjC 语法但是 %s，必须重命名为 .mm" % ext))
        if ext in (".c", ".cc", ".cpp"):
            for h in OBJC_HEADERS:
                if ("#import" in txt or "#include" in txt) and h in txt:
                    problems.append(("EXT", p, "纯 C/C++ 文件引了 ObjC 头 %s（会编不过）" % h))
        if ext in (".m", ".mm", ".xm") and "#import <Foundation/Foundation.h>" not in txt \
                and "#import <UIKit/UIKit.h>" not in txt:
            notes.append(("EXT?", p, "ObjC 文件未显式 import Foundation/UIKit（可能靠头文件传递）"))
        if ext == ".xm" and "%hook" not in txt and "%ctor" not in txt and "%group" not in txt:
            notes.append(("LOGOS", p, "没有 Logos 指令"))

    # ---- 2. 括号平衡
    for p in files:
        txt = open(p, encoding="utf8").read()
        code = strip_code(txt)
        for o, c, name in (("{", "}", "{}"), ("(", ")", "()"), ("[", "]", "[]")):
            if code.count(o) != code.count(c):
                problems.append(("BAL", p, "%s 不平衡：%d vs %d"
                                 % (name, code.count(o), code.count(c))))

    # ---- 3. @interface/@implementation 与 @end
    for p in files:
        txt = open(p, encoding="utf8").read()
        n_iface = len(re.findall(r"@(interface|implementation|protocol)\b", txt))
        n_end = len(re.findall(r"@end\b", txt))
        if n_iface != n_end:
            problems.append(("OBJC", p, "@interface/@implementation=%d 但 @end=%d"
                             % (n_iface, n_end)))

    # ---- 4. #import "x.h" 存在性
    for p in files:
        txt = open(p, encoding="utf8").read()
        for m in re.finditer(r'#\s*(?:import|include)\s+"([^"]+)"', txt):
            rel = m.group(1)
            cand = [os.path.join(os.path.dirname(p), rel),
                    os.path.join(SRC, rel),
                    os.path.join(SRC, "include", rel)]
            if not any(os.path.exists(c) for c in cand):
                problems.append(("INC", p, '找不到头文件 "%s"' % rel))

    # ---- 5. bb_* / shield:: 符号声明与定义
    declared = set()
    defined = set()
    static_defs = set()
    for p in files:
        txt = open(p, encoding="utf8").read()
        code = strip_code(txt)
        if p.endswith((".h", ".hpp")):
            for m in re.finditer(r"\b(bb_[A-Za-z0-9_]+)\s*\(", code):
                declared.add(m.group(1))
        else:
            # 定义：name(...) 后面（允许换行/注释）紧跟 {；extern "C" / 返回类型都能容忍
            for m in re.finditer(r"\b(bb_[A-Za-z0-9_]+)\s*\([^;{}]*\)\s*\{", code, re.S):
                defined.add(m.group(1))
            for m in re.finditer(r"\bstatic\b[^;{}()]*\b(bb_[A-Za-z0-9_]+)\s*\([^;{}]*\)\s*\{",
                                 code, re.S):
                static_defs.add(m.group(1))
    used = set()
    for p in files:
        txt = open(p, encoding="utf8").read()
        used |= set(re.findall(r"\b(bb_[A-Za-z0-9_]+)\s*\(", txt))
    for sym in sorted(used):
        if sym not in declared and sym not in static_defs:
            problems.append(("DECL", "-", "%s() 被使用但没在任何头文件里声明" % sym))
        if sym not in defined and sym not in static_defs:
            problems.append(("DEF", "-", "%s() 有声明/使用但没有实现" % sym))

    # ---- 6. 头文件里的方法是否有实现
    hdr_methods = collections.defaultdict(set)
    for p in files:
        if not p.endswith((".h", ".hpp")):
            continue
        txt = open(p, encoding="utf8").read()
        for m in re.finditer(r"^\s*-\s*\([^)]*\)\s*([A-Za-z0-9_]+(?::[A-Za-z0-9_]*)*)", txt, re.M):
            hdr_methods[m.group(1)].add(os.path.basename(p))
    impl_methods = set()
    for p in files:
        if p.endswith((".m", ".mm", ".xm")):
            txt = open(p, encoding="utf8").read()
            for m in re.finditer(r"^\s*-\s*\([^)]*\)\s*([A-Za-z0-9_]+(?::[A-Za-z0-9_]*)*)", txt, re.M):
                impl_methods.add(m.group(1))
    for name, where in sorted(hdr_methods.items()):
        if name not in impl_methods:
            problems.append(("IMPL", ",".join(sorted(where)), "方法 -%s 只在头文件里声明" % name))

    # ---- 7. C 符号重复定义
    defs = collections.defaultdict(list)
    for p in files:
        if p.endswith((".h", ".hpp")):
            continue
        txt = open(p, encoding="utf8").read()
        for m in re.finditer(r"^\s*(?:extern\s+\"C\"\s+)?(?:static\s+)?"
                             r"(?:void|int|BOOL|id|bool|NSString\s*\*|IMP|char\s*\*)\s+"
                             r"(bb_[A-Za-z0-9_]+)\s*\([^;]*\)\s*\{", txt, re.M):
            defs[m.group(1)].append(os.path.basename(p))
    for sym, where in defs.items():
        if len(where) > 1:
            problems.append(("DUP", ",".join(where), "%s() 多处定义" % sym))

    # ---- 输出
    print("检查文件 %d 个：%s" % (len(files),
          ", ".join(sorted(os.path.basename(f) for f in files))))
    print()
    if not problems:
        print("✅ 硬错误 0 条")
    for kind, where, msg in problems:
        print("[%s] %-22s %s" % (kind, where, msg))
    if notes:
        print("\n提示（不阻断）：")
        for kind, where, msg in notes:
            print("[%s] %-22s %s" % (kind, where, msg))
    print("\n合计硬错误：%d" % len(problems))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
