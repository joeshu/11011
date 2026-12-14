#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""下载 GitHub Actions artifact（通过 API，不需要 gh CLI）。
处理 GitHub 302→blob storage 重定向（重定向 URL 不带 auth header）。"""
import argparse
import os
import urllib.request
import json
import zipfile
import io

TOKEN = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or ""
if not TOKEN:
    # 兼容：早期把 token 值当变量名导出的写法（值 = 变量名本身）
    for k in os.environ:
        if k.startswith("github_pat_"):
            TOKEN = k
            break
if not TOKEN:
    # 从 tools/.gh_token 读（本地文件，不入库）
    _p = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".gh_token")
    if os.path.exists(_p):
        with open(_p, "r", encoding="utf-8") as f:
            TOKEN = f.read().strip()

OWNER = "joeshu"
REPO = "11011"

def api_get(url):
    req = urllib.request.Request(url, headers={
        "Authorization": f"token {TOKEN}",
        "Accept": "application/vnd.github+json",
    })
    return urllib.request.urlopen(req, timeout=60)

def list_artifacts(run_id):
    data = json.loads(api_get(f"https://api.github.com/repos/{OWNER}/{REPO}/actions/runs/{run_id}/artifacts").read())
    arts = data.get("artifacts", [])
    if not arts:
        print("（无 artifact）")
        return
    for a in arts:
        print(f"  {a['name']}  id={a['id']}  size={a['size_in_bytes']}")
    return arts

def download_artifact(artifact_id, out_dir):
    url = f"https://api.github.com/repos/{OWNER}/{REPO}/actions/artifacts/{artifact_id}/zip"
    # GitHub 返回 302 → blob.storage URL；blob URL 不接受 auth header
    # 方案：用 urllib 的 HTTPRedirectHandler，重定向时去掉 auth header
    class NoAuthRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, hdrs, newurl):
            new_req = urllib.request.Request(newurl)
            # 不复制 Authorization header
            return new_req
    opener = urllib.request.build_opener(NoAuthRedirect)
    req = urllib.request.Request(url, headers={
        "Authorization": f"token {TOKEN}",
        "Accept": "application/vnd.github+json",
        "User-Agent": "python-urllib",
    })
    resp = opener.open(req, timeout=120)
    raw = resp.read()
    print(f"下载 {len(raw)} bytes")
    os.makedirs(out_dir, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
        for name in zf.namelist():
            path = os.path.join(out_dir, name)
            with open(path, "wb") as f:
                f.write(zf.read(name))
            print(f"  → {path} ({os.path.getsize(path)} bytes)")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("run_id", help="CI run id")
    p.add_argument("-o", "--out", default="dist", help="输出目录")
    p.add_argument("-a", "--artifact", type=int, default=0, help="指定 artifact id")
    args = p.parse_args()

    arts = list_artifacts(args.run_id)
    if not arts:
        return
    for a in arts:
        if args.artifact and a["id"] != args.artifact:
            continue
        print(f"\n下载 {a['name']} (id={a['id']})…")
        download_artifact(a["id"], args.out)

if __name__ == "__main__":
    main()
