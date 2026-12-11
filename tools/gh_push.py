#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gh_push.py —— 用 GitHub Git Data API 推送（绕过 github.com:443 被封）。

本机到 github.com:443 的连接会被重置，但 api.github.com 可通，所以：
  blob → tree → commit → ref 四步走 REST API，效果等同 git push。

token 从环境变量取（本机是「名字即 token」的注入形式，两种都支持）：
  GITHUB_TOKEN / GH_TOKEN / github_pat_*

用法：
  python tools/gh_push.py --repo joeshu/11011 --branch main --message "msg"
  python tools/gh_push.py --dry-run        # 只列出会推送的文件
"""
import base64
import fnmatch
import json
import os
import sys
import urllib.error
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "https://api.github.com"

# 与 .gitignore 同源（这里显式列一遍，避免依赖 git 可执行文件）
IGNORE_PATTERNS = [
    "sw*.txt", "shard*.txt", "blk*.txt", "blkr*.txt", "f_*.txt", "m_*.txt",
    "syms.txt", "dec_funcs.txt", "cand_funcs.txt", "extra.txt",
    "analysis_strings_raw.txt", "analysis_plain_strings.txt",
    "analysis_decoded.txt", "analysis_decoded_all.txt",
    "analysis_dec_all3.txt", "analysis_dec_all4.txt", "analysis_xref.json",
    ".theos/*", "packages/*", "obj/*", "layout/*", "*.deb", "*.dylib", "*.o",
    "*.log", "*.db", "runs/*", "__pycache__/*", "*.pyc", "licenses.db",
]
IGNORE_DIRS = {".git", ".theos", "packages", "obj", "layout", "runs",
               "__pycache__", "node_modules", ".venv"}


def token():
    for k in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(k):
            return os.environ[k]
    for name, val in os.environ.items():
        if name.startswith("github_pat_") and val.startswith("github_pat_"):
            return val
        if val.startswith("github_pat_") and len(val) > 40:
            return val
    return None


def api(method, path, tok, body=None):
    url = API + path
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Authorization", "Bearer " + tok)
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "bbtweak-push")
    if data:
        req.add_header("content-type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", "replace")
        return e.code, {"error": raw}


def collect():
    out = []
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in IGNORE_DIRS]
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, ROOT).replace("\\", "/")
            if any(fnmatch.fnmatch(fn, p) for p in IGNORE_PATTERNS):
                continue
            size = os.path.getsize(full)
            if size > 2 * 1024 * 1024:      # API 单文件上限远高于此，这里只是防呆
                print("跳过过大文件：%s (%.1f MB)" % (rel, size / 1048576))
                continue
            out.append(rel)
    return sorted(out)


def main():
    args = sys.argv[1:]
    repo = "joeshu/11011"
    branch = "main"
    message = "BBTweak 2.2.1 源码重建 + CI"
    dry = "--dry-run" in args
    for i, a in enumerate(args):
        if a == "--repo":
            repo = args[i + 1]
        elif a == "--branch":
            branch = args[i + 1]
        elif a == "--message":
            message = args[i + 1]

    files = collect()
    print("待推送 %d 个文件：" % len(files))
    total = 0
    for f in files:
        s = os.path.getsize(os.path.join(ROOT, f))
        total += s
        print("  %-46s %7.1f KB" % (f, s / 1024))
    print("合计 %.1f KB" % (total / 1024))
    if dry:
        return 0

    tok = token()
    if not tok:
        print("❌ 找不到 GitHub token")
        return 2

    st, me = api("GET", "/user", tok)
    print("token 属于：%s" % me.get("login"))

    # 0) 空仓库：Git Data API 的 blob/tree 会 409（Git Repository is empty），
    #    先用 Contents API 落一个 README 建立首个提交，之后再用 Git Data API 整体覆盖。
    st, ref0 = api("GET", "/repos/%s/git/ref/heads/%s" % (repo, branch), tok)
    if st != 200:
        print("仓库为空（ref 查询 %s），用 Contents API 初始化首个提交…" % st)
        raw = open(os.path.join(ROOT, "README.md"), "rb").read()
        st2, r2 = api("PUT", "/repos/%s/contents/README.md" % repo, tok,
                      {"message": message, "content": base64.b64encode(raw).decode(),
                       "branch": branch})
        if st2 not in (200, 201):
            print("❌ 初始化失败：%s %s" % (st2, r2))
            return 1
        print("✅ 初始化提交 %s" % r2["commit"]["sha"])
        st, ref0 = api("GET", "/repos/%s/git/ref/heads/%s" % (repo, branch), tok)

    # 1) blobs
    tree = []
    for f in files:
        raw = open(os.path.join(ROOT, f), "rb").read()
        st, r = api("POST", "/repos/%s/git/blobs" % repo, tok,
                    {"content": base64.b64encode(raw).decode(), "encoding": "base64"})
        if st not in (200, 201):
            print("❌ blob 失败 %s: %s %s" % (f, st, r))
            return 1
        tree.append({"path": f, "mode": "100644", "type": "blob", "sha": r["sha"]})
    print("✅ %d 个 blob" % len(tree))

    # 2) tree
    st, r = api("POST", "/repos/%s/git/trees" % repo, tok, {"tree": tree})
    if st not in (200, 201):
        print("❌ tree 失败：%s %s" % (st, r))
        return 1
    tree_sha = r["sha"]
    print("✅ tree %s" % tree_sha)

    # 3) commit（有父提交则带上）
    parents = []
    st, ref = api("GET", "/repos/%s/git/ref/heads/%s" % (repo, branch), tok)
    if st == 200:
        parents = [ref["object"]["sha"]]
        print("   父提交 %s" % parents[0])
    st, r = api("POST", "/repos/%s/git/commits" % repo, tok,
                {"message": message, "tree": tree_sha, "parents": parents})
    if st not in (200, 201):
        print("❌ commit 失败：%s %s" % (st, r))
        return 1
    commit_sha = r["sha"]
    print("✅ commit %s" % commit_sha)

    # 4) ref
    if parents:
        st, r = api("PATCH", "/repos/%s/git/refs/heads/%s" % (repo, branch), tok,
                    {"sha": commit_sha, "force": False})
    else:
        st, r = api("POST", "/repos/%s/git/refs" % repo, tok,
                    {"ref": "refs/heads/" + branch, "sha": commit_sha})
    if st not in (200, 201):
        print("❌ ref 更新失败：%s %s" % (st, r))
        return 1
    print("✅ %s → %s" % (branch, commit_sha))
    print("https://github.com/%s/commit/%s" % (repo, commit_sha))
    return 0


if __name__ == "__main__":
    sys.exit(main())
