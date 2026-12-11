#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""license_server.py —— BBTweak「机器码 → 后台远程激活」服务端实现（重建）

对应样本里的两个前缀串：
    verify_http_      (0xf7d23d)  客户端上报机器码换 token
    discovery_http_   (0xf7d220)  客户端拉 hook 配置
以及 keychain 键 token_saved、状态串 verified / not_authorized / authorization_failed。

核心思想（为什么后台只要机器码就能激活）：
    机器码 = 设备指纹的确定性摘要，是这台设备的唯一标识；
    客户端**不做本地判定**，只负责上报 + 校验服务端签名；
    "激活" = 在服务端把该机器码对应的记录置为 authorized（可带到期时间/功能组）；
    客户端下一次 verify 就会拿到签名 token，写入 keychain，随即 verified → 装 hook。

运行：
    python license_server.py --port 8787 --admin-token s3cret
    # 另开一个窗口模拟客户端
    curl -s -X POST localhost:8787/v1/verify -d '{"v":1,"code":"AABB...","app":"tv.rexnow.app"}'
    curl -s -X POST localhost:8787/admin/activate -H 'x-admin-token: s3cret' \
         -d '{"code":"AABB...","app":"tv.rexnow.app","plan":"pro","days":365}'
    curl -s -X POST localhost:8787/v1/verify -d '{"v":1,"code":"AABB...","app":"tv.rexnow.app"}'
"""

import argparse
import base64
import hashlib
import hmac
import json
import os
import sqlite3
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# 与客户端内嵌的 33 字节模块 key 同源（真实部署请换成随机 32 字节并只放在服务端）
SIGN_KEY = b"j4c9887df5817eedbefd57d0c98837e77"
ADMIN_TOKEN = os.environ.get("BB_ADMIN_TOKEN", "s3cret")
DB_PATH = os.environ.get("BB_DB", "licenses.db")

# ------------------------------------------------------------------ 数据库


def db():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS licenses (
            code        TEXT PRIMARY KEY,   -- 机器码（32 hex）
            app         TEXT NOT NULL,      -- bundle id
            plan        TEXT NOT NULL,      -- basic / pro / ...
            issued_at   INTEGER NOT NULL,
            expire_at   INTEGER NOT NULL,   -- 0 = 永久
            revoked     INTEGER NOT NULL DEFAULT 0,
            note        TEXT DEFAULT ''
        )""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS audit (
            ts      INTEGER NOT NULL,
            action  TEXT NOT NULL,
            code    TEXT NOT NULL,
            detail  TEXT
        )""")
    conn.commit()
    return conn


def audit(conn, action, code, detail=""):
    conn.execute("INSERT INTO audit(ts,action,code,detail) VALUES(?,?,?,?)",
                 (int(time.time()), action, code, detail))
    conn.commit()


def lookup(conn, code):
    cur = conn.execute(
        "SELECT code,app,plan,issued_at,expire_at,revoked FROM licenses WHERE code=?",
        (code,))
    return cur.fetchone()


# ------------------------------------------------------------------ token
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b64u_dec(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def issue_token(code, app, plan, expire_at, nonce=""):
    payload = {
        "c": code, "a": app, "p": plan,
        "iat": int(time.time()),
        "exp": int(expire_at),
        "n": nonce,
    }
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = hmac.new(SIGN_KEY, body, hashlib.sha256).digest()
    return b64u(body) + "." + b64u(sig), payload


def verify_token(token):
    """供客户端/服务端自检使用：校验签名 + 过期。"""
    try:
        p, s = token.split(".")
        body, sig = b64u_dec(p), b64u_dec(s)
    except Exception:
        return None
    if not hmac.compare_digest(sig, hmac.new(SIGN_KEY, body, hashlib.sha256).digest()):
        return None
    payload = json.loads(body)
    if payload.get("exp") and payload["exp"] < time.time():
        return None
    return payload


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "BBLicense/2.2.1"

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("content-type", "application/json; charset=utf-8")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("content-length") or 0)
        if n <= 0:
            return {}
        raw = self.rfile.read(n)
        try:
            return json.loads(raw)
        except Exception:
            return {}

    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    # ---------------- 客户端接口
    def do_POST(self):
        path = urlparse(self.path).path
        req = self._body()
        conn = db()

        if path == "/v1/verify":
            return self.handle_verify(conn, req)

        if path == "/admin/activate":
            if self.headers.get("x-admin-token") != ADMIN_TOKEN:
                return self._json({"error": "forbidden"}, 403)
            code = (req.get("code") or "").strip().upper()
            app = req.get("app") or ""
            plan = req.get("plan") or "pro"
            days = int(req.get("days") or 0)
            if not code or len(code) not in (32, 40):
                return self._json({"error": "bad code"}, 400)
            expire = int(time.time()) + days * 86400 if days else 0
            conn.execute(
                "INSERT INTO licenses(code,app,plan,issued_at,expire_at,revoked,note)"
                " VALUES(?,?,?,?,?,0,?)"
                " ON CONFLICT(code) DO UPDATE SET app=excluded.app, plan=excluded.plan,"
                " expire_at=excluded.expire_at, revoked=0",
                (code, app, plan, int(time.time()), expire, req.get("note", "")))
            conn.commit()
            audit(conn, "activate", code, f"app={app} plan={plan} days={days}")
            return self._json({"ok": True, "code": code, "app": app,
                               "plan": plan, "expire_at": expire})

        if path == "/admin/revoke":
            if self.headers.get("x-admin-token") != ADMIN_TOKEN:
                return self._json({"error": "forbidden"}, 403)
            code = (req.get("code") or "").strip().upper()
            conn.execute("UPDATE licenses SET revoked=1 WHERE code=?", (code,))
            conn.commit()
            audit(conn, "revoke", code)
            return self._json({"ok": True, "code": code, "revoked": True})

        if path == "/admin/list":
            if self.headers.get("x-admin-token") != ADMIN_TOKEN:
                return self._json({"error": "forbidden"}, 403)
            rows = conn.execute(
                "SELECT code,app,plan,expire_at,revoked FROM licenses ORDER BY issued_at DESC"
            ).fetchall()
            return self._json({"licenses": [
                {"code": r[0], "app": r[1], "plan": r[2],
                 "expire_at": r[3], "revoked": bool(r[4])} for r in rows]})

        return self._json({"error": "not found"}, 404)

    def do_GET(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        conn = db()

        # 客户端拉 hook 配置（对应 discovery_http_）
        if u.path == "/v1/discovery":
            code = (q.get("code") or "").upper()
            row = lookup(conn, code)
            if not row or row[5] or (row[4] and row[4] < time.time()):
                return self._json({"state": "not_authorized"}, 403)
            # payload / block0..block4：真实工程里是加密+分块的脚本与 hook 清单
            return self._json({
                "state": "verified",
                "payload": {
                    "ret1": ["tv.rexnow.app"],
                    "ret2": ["flux.inchmade.app"],
                    "ret3": [],
                    "ret4": [],
                },
                "blocks": {"block0": "", "block1": "", "block2": "",
                           "block3": "", "block4": ""},
                "plan": row[2],
                "expire_at": row[4],
            })

        if u.path == "/health":
            return self._json({"ok": True, "ts": int(time.time())})

        return self._json({"error": "not found"}, 404)

    # ---------------- 授权判定（远程激活的唯一判据）
    def handle_verify(self, conn, req):
        code = (req.get("code") or "").strip().upper()
        app = req.get("app") or ""
        if not code:
            return self._json({"state": "not_authorized", "reason": "no code"}, 400)

        row = lookup(conn, code)
        if not row:
            audit(conn, "verify_unknown", code, f"app={app}")
            return self._json({"state": "not_authorized", "reason": "unregistered"})
        _, app_db, plan, issued, expire, revoked = row
        if revoked:
            audit(conn, "verify_revoked", code)
            return self._json({"state": "not_authorized", "reason": "revoked"})
        if expire and expire < time.time():
            audit(conn, "verify_expired", code)
            return self._json({"state": "not_authorized", "reason": "expired"})
        if app and app_db and app != app_db:
            audit(conn, "verify_app_mismatch", code, f"{app} != {app_db}")
            return self._json({"state": "not_authorized", "reason": "app_mismatch"})

        token, payload = issue_token(code, app_db or app, plan, expire,
                                     req.get("nonce", ""))
        audit(conn, "verify_ok", code, f"plan={plan}")
        return self._json({
            "state": "verified",
            "token": token,
            "plan": plan,
            "expire_at": expire,
            "server_time": int(time.time()),
        })


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8787)
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--selftest", action="store_true", help="跑一遍端到端自检后退出")
    a = ap.parse_args()

    if a.selftest:
        conn = db()
        code = "3EA5291162A48B80A88F7AB24B79567E"
        conn.execute("DELETE FROM licenses WHERE code=?", (code,))
        conn.commit()
        print("1) 未注册 →", lookup(conn, code))
        conn.execute("INSERT INTO licenses(code,app,plan,issued_at,expire_at,revoked)"
                     " VALUES(?,?,?,?,?,0)",
                     (code, "tv.rexnow.app", "pro", int(time.time()), 0))
        conn.commit()
        row = lookup(conn, code)
        print("2) 激活后 →", row)
        token, payload = issue_token(code, row[1], row[2], row[4], "nonce-1")
        print("3) token 前 48 字符 →", token[:48])
        print("4) 自校验 →", verify_token(token))
        bad = token[:-3] + "AAA"
        print("5) 篡改后校验 →", verify_token(bad))
        return

    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"license server on http://{a.host}:{a.port}  db={DB_PATH}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
