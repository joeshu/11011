#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""clang_check.py —— 用真实 clang 把 src/ 全量过一遍（-fsyntax-only / 可选 -c 出 .o）。

没有 Apple SDK，所以这里用 tools/mocksdk 的假 SDK（只补**声明**），编译器仍是真 clang：
  · 语法错（少分号、括号、@end 不配对）
  · 类型错（返回值不符、隐式转换失败、未声明标识符）
  · ARC 违规（__bridge 缺失、把对象指针塞进 C 结构）
  · 代码生成问题（--object 时真出 .o：ARC 降级、blocks 降级、C++ 模板实例化）

它不做的：不链接、不验证 ABI/运行时行为、不产出 arm64/iOS 目标文件。

用法：
    python tools/clang_check.py [--object] [--verbose] [--triple=<target triple>]

跨平台：Windows 默认 --target=x86_64-w64-windows-gnu；Linux/macOS 默认用本机三元组。
clang 查找顺序：$CLANG → PATH → Windows 常见安装位置（D:\\llvm\\** / Program Files\\LLVM）。
"""
import glob
import os
import re
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
MOCK = os.path.join(ROOT, "tools", "mocksdk")

# 三元组：命令行 > 平台默认
_triple_arg = [a for a in sys.argv if a.startswith("--triple=")]
if _triple_arg:
    TRIPLE = ["--target=" + _triple_arg[-1].split("=", 1)[1]]
elif os.name == "nt":
    TRIPLE = ["--target=x86_64-w64-windows-gnu"]
else:
    TRIPLE = []

# 用绝对路径：Tweak.xm 的转换产物在临时目录里编译，相对 -I 会失效
BASE = TRIPLE + ["-fsyntax-only", "-fblocks",
                 "-I" + SRC, "-I" + os.path.join(SRC, "include"), "-I" + MOCK,
                 "-Wno-unused-parameter", "-Wno-unused-variable",
                 "-Wno-unused-function", "-Wno-objc-root-class",
                 "-Wno-nullability-completeness"]

ERR_RE = re.compile(r":\s*(?:fatal\s+)?error:")
WARN_RE = re.compile(r":\s*warning:")


def find_clang():
    env = os.environ.get("CLANG")
    if env and os.path.exists(env):
        return env
    for name in ("clang", "clang.exe"):
        for d in os.environ.get("PATH", "").split(os.pathsep):
            p = os.path.join(d, name)
            if os.path.exists(p):
                return p
    for pat in (r"D:\llvm\**\bin\clang.exe", r"C:\Program Files\LLVM\bin\clang.exe",
                "/usr/bin/clang", "/usr/local/opt/llvm/bin/clang"):
        hit = sorted(glob.glob(pat, recursive=True))
        if hit:
            return hit[-1]
    return None


def runtime_flag(clang):
    """不同版本接受的 -fobjc-runtime 值不同，挨个探测。"""
    for val in ("ios-15.0", "ios", "macosx-15.0", "macosx"):
        r = subprocess.run([clang] + TRIPLE + ["-x", "objective-c++", "-fobjc-arc",
                            "-fobjc-runtime=" + val, "-fsyntax-only", "-"],
                           input=b"@interface A @end\n@implementation A @end\n",
                           capture_output=True)
        if r.returncode == 0:
            return val
    return None


def logos_to_cxx(text):
    """把 Logos 的 %ctor 改写成普通 C++（只为过语法检查）。"""
    out = []
    for line in text.splitlines():
        if re.match(r"\s*%ctor\s*\{", line):
            out.append("__attribute__((constructor)) static void __logos_ctor(void);")
            out.append("static void __logos_ctor(void) {")
        elif re.match(r"\s*%hook\s+", line):
            out.append("// %hook " + line.split(None, 1)[1])
        elif re.match(r"\s*%end\s*$", line):
            out.append("// %end")
        else:
            out.append(line)
    return "\n".join(out) + "\n"


def main():
    verbose = "--verbose" in sys.argv
    emit_object = "--object" in sys.argv
    clang = find_clang()
    if not clang:
        print("❌ 找不到 clang（设 CLANG=/path/to/clang）")
        return 2
    rt = runtime_flag(clang)
    if not rt:
        print("❌ clang 不支持任何 -fobjc-runtime 取值")
        return 2

    print("clang : %s" % clang)
    print("runtime: -fobjc-runtime=%s" % rt)
    print("mock SDK: %s" % MOCK)
    print()

    files = sorted(glob.glob(os.path.join(SRC, "*.mm")) + glob.glob(os.path.join(SRC, "*.cpp")))
    xm = glob.glob(os.path.join(SRC, "*.xm"))

    tmpdir = tempfile.mkdtemp(prefix="bbtweak-logos-")
    jobs = []
    for f in files:
        ext = os.path.splitext(f)[1]
        if ext in (".mm", ".m"):
            flags = ["-x", "objective-c++", "-std=c++17", "-fobjc-arc",
                     "-fobjc-runtime=" + rt]
        else:
            flags = ["-x", "c++", "-std=c++17"]
        jobs.append((os.path.basename(f), f, flags))

    for f in xm:
        dst = os.path.join(tmpdir, os.path.basename(f) + ".mm")
        open(dst, "w", encoding="utf8").write(logos_to_cxx(open(f, encoding="utf8").read()))
        jobs.append((os.path.basename(f) + " (Logos→C++)", dst,
                     ["-x", "objective-c++", "-std=c++17", "-fobjc-arc",
                      "-fobjc-runtime=" + rt]))

    total_err = 0
    total_warn = 0
    failed = []
    objdir = tempfile.mkdtemp(prefix="bbtweak-obj-")
    for name, path, flags in jobs:
        extra = []
        if emit_object:
            # 真编译到 .o：会跑 ARC 降级、blocks 降级、C++ 模板实例化等代码生成路径
            extra = ["-c", "-o", os.path.join(objdir, re.sub(r"[^\w.-]", "_", name) + ".o")]
            extra = [f for f in BASE if f != "-fsyntax-only"] + extra
        else:
            extra = BASE
        r = subprocess.run([clang] + extra + flags + [os.path.basename(path) if path.startswith(SRC) else path],
                           cwd=SRC if path.startswith(SRC) else tmpdir,
                           capture_output=True, text=True, errors="replace")
        errs = [l for l in r.stderr.splitlines() if ERR_RE.search(l)]
        warns = [l for l in r.stderr.splitlines() if WARN_RE.search(l)]
        if r.returncode != 0 and not errs:
            # 退出码非 0 但没解析出 error 行（例如驱动层报错），也算失败
            errs = ["clang 退出码 %d：%s" % (r.returncode,
                                             (r.stderr.strip().splitlines() or [""])[-1][:200])]
        total_err += len(errs)
        total_warn += len(warns)
        mark = "✅" if not errs else "❌"
        objnote = ""
        if emit_object:
            objpath = os.path.join(objdir, re.sub(r"[^\w.-]", "_", name) + ".o")
            objnote = "  obj=%s" % ("有" if os.path.exists(objpath) else "**缺**")
        print("%s %-32s errors=%-3d warnings=%d%s" % (mark, name, len(errs), len(warns), objnote))
        if errs:
            failed.append(name)
            for l in errs[: (40 if verbose else 8)]:
                print("     " + l.strip())
        elif verbose and warns:
            for l in warns[:5]:
                print("     " + l.strip())

    if emit_object:
        print("\n[objdir] %s" % objdir)
    print()
    nobj = len(glob.glob(os.path.join(objdir, "*.o"))) if emit_object else 0
    print("合计：%d 个错误，%d 个警告，%d/%d 个文件有问题%s"
          % (total_err, total_warn, len(failed), len(jobs),
             "，产出 %d 个 .o" % nobj if emit_object else ""))
    if failed:
        print("失败文件：" + ", ".join(sorted(set(failed))))
        return 1
    print("✅ 全部文件通过 clang 语法/类型/ARC%s检查" % ("/代码生成" if emit_object else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
