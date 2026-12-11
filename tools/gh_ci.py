#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""gh_ci.py —— 通过 API 查看/跟踪 GitHub Actions 运行（不依赖 gh CLI）。

用法：
  python tools/gh_ci.py runs                 # 最近几次运行与状态
  python tools/gh_ci.py jobs <run_id>        # 某次运行的 job/step 状态
  python tools/gh_ci.py log <job_id> [tail]  # 打印某 job 的日志尾部（默认 120 行）
  python tools/gh_ci.py watch [超时秒]       # 轮询直到本次运行结束
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API = "https://api.github.com"
REPO = "joeshu/11011"


def token():
    for k in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(k):
            return os.environ[k]
    for name, val in os.environ.items():
        if val.startswith("github_pat_") and len(val) > 40:
            return val
    return None


def api(path, raw=False):
    req = urllib.request.Request(API + path)
    req.add_header("Authorization", "Bearer " + token())
    req.add_header("Accept", "application/vnd.github+json")
    req.add_header("User-Agent", "bbtweak-ci")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read()
            return r.status, (data if raw else json.loads(data))
    except urllib.error.HTTPError as e:
        return e.code, e.read() if raw else {"error": e.read().decode("utf-8", "replace")}


def fetch_log(job_id):
    """logs 端点 302 到对象存储：先用 token 拿 Location，再**不带** Authorization 下载。"""
    url = "%s/repos/%s/actions/jobs/%s/logs" % (API, REPO, job_id)

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    req = urllib.request.Request(url)
    req.add_header("Authorization", "Bearer " + token())
    req.add_header("User-Agent", "bbtweak-ci")
    opener = urllib.request.build_opener(NoRedirect)
    try:
        with opener.open(req, timeout=60) as r:
            return r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        loc = e.headers.get("Location")
        if not loc:
            return "HTTP %s: %s" % (e.code, e.read().decode("utf-8", "replace")[:500])
    try:
        with urllib.request.urlopen(loc, timeout=120) as r:   # 不带 Authorization
            return r.read().decode("utf-8", "replace")
    except Exception as e:                                    # noqa: BLE001
        return "下载日志失败：%s" % e


def cmd_runs():
    st, r = api("/repos/%s/actions/runs?per_page=8" % REPO)
    if st != 200:
        print("ERR", st, r)
        return 1
    runs = r.get("workflow_runs", [])
    if not runs:
        print("还没有任何运行（workflow 可能未注册）")
        return 1
    for w in runs:
        print("#%-4d %-10s %-8s %-22s %s" % (w["id"], w["status"], w["conclusion"] or "-",
                                             w["name"], w["head_sha"][:8]))
    return 0


def cmd_jobs(run_id):
    st, r = api("/repos/%s/actions/runs/%s/jobs?per_page=50" % (REPO, run_id))
    if st != 200:
        print("ERR", st, r)
        return 1
    for j in r.get("jobs", []):
        print("\n[%s] %-40s %s / %s" % (j["id"], j["name"], j["status"],
                                        j["conclusion"] or "-"))
        for s in j.get("steps", []):
            print("   %-2s %-46s %s" % (s["number"], s["name"], s["conclusion"] or s["status"]))
    return 0


def cmd_log(job_id, tail=120):
    text = fetch_log(job_id)
    lines = text.splitlines()
    for l in lines[-tail:]:
        print(l)
    return 0


def cmd_watch(timeout=1800):
    t0 = time.time()
    last = ""
    while time.time() - t0 < timeout:
        st, r = api("/repos/%s/actions/runs?per_page=3" % REPO)
        if st == 200 and r.get("workflow_runs"):
            runs = r["workflow_runs"]
            line = " | ".join("%s:%s/%s" % (w["id"], w["status"], w["conclusion"] or "-")
                              for w in runs[:2])
            if line != last:
                print("[%5ds] %s" % (time.time() - t0, line), flush=True)
                last = line
            if all(w["status"] == "completed" for w in runs[:2]):
                print("\n完成。")
                return cmd_runs()
        time.sleep(15)
    print("超时未完成")
    return 1


def main():
    if len(sys.argv) < 2:
        print(__doc__)
        return 2
    c = sys.argv[1]
    if c == "runs":
        return cmd_runs()
    if c == "jobs":
        return cmd_jobs(sys.argv[2])
    if c == "log":
        return cmd_log(sys.argv[2], int(sys.argv[3]) if len(sys.argv) > 3 else 120)
    if c == "watch":
        return cmd_watch(int(sys.argv[2]) if len(sys.argv) > 2 else 1800)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main())
