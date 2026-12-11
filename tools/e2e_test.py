#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""e2e_test.py —— 激活链路端到端测试（自带服务端，不需要外网/端口占用）。

覆盖「后台拿到机器码 → 远程激活 → 客户端拿到 token → 拉配置」全链路，
也正是 CI 里必须绿的那条：

  1. /health
  2. 未注册 → /v1/verify 返回 not_authorized（unregistered）
  3. 后台 /admin/activate 置 authorized（这就是"远程激活"）
  4. /v1/verify 返回 verified + 签名 token，且 token 用客户端算法可验通
  5. /v1/discovery 返回 payload(ret1/ret2) 与 block0..4
  6. /admin/revoke → /v1/verify 回到 not_authorized(revoked)
  7. 篡改 token 一个字节 → 客户端校验必须失败
  8. 换机器码 / 换 App → 绑定校验必须失败

跑法： python tools/e2e_test.py
"""
import hashlib
import hmac
import http.client
import json
import os
import sqlite3
import sys
import tempfile
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# 必须在 import license_server 之前指定临时库，避免在仓库里留下 licenses.db
_tmpdb = os.path.join(tempfile.mkdtemp(prefix="bbtweak-e2e-"), "licenses.db")
os.environ["BB_DB"] = _tmpdb
os.environ.setdefault("BB_ADMIN_TOKEN", "e2e-token")
sys.path.insert(0, os.path.join(ROOT, "server"))

import license_server as srv  # noqa: E402
from http.server import ThreadingHTTPServer  # noqa: E402

CODE = "3EA5291162A48B80A88F7AB24B79567E"
APP = "tv.rexnow.app"


# ---------------------------------------------------------------- 客户端复刻
def client_b64url_decode(s):
    t = s.replace("-", "+").replace("_", "/")
    while len(t) % 4:
        t += "="
    import base64
    return base64.b64decode(t)


def client_b64url_encode(b):
    import base64
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def client_verify(token, code, bundle_id):
    """等价于 Activation.mm 的 bb_verify_token()。"""
    if not token or token.count(".") != 1:
        return None
    p, s = token.split(".")
    payload, sig = client_b64url_decode(p), client_b64url_decode(s)
    if not hmac.compare_digest(sig, hmac.new(srv.SIGN_KEY, payload, hashlib.sha256).digest()):
        return None
    j = json.loads(payload)
    if j.get("c") != code:
        return None
    if bundle_id and j.get("a") != bundle_id:
        return None
    return j


class Client:
    def __init__(self, port):
        self.port = port

    def req(self, method, path, body=None, admin=False):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"content-type": "application/json"}
        if admin:
            headers["x-admin-token"] = os.environ["BB_ADMIN_TOKEN"]
        data = json.dumps(body).encode() if body is not None else None
        c.request(method, path, body=data, headers=headers)
        r = c.getresponse()
        raw = r.read()
        c.close()
        try:
            return r.status, json.loads(raw)
        except Exception:
            return r.status, raw.decode("utf-8", "replace")


def expect(cond, msg):
    if not cond:
        print("❌ " + msg)
        sys.exit(1)
    print("✅ " + msg)


def main():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), srv.Handler)
    port = httpd.server_address[1]
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    cli = Client(port)
    print("license server → http://127.0.0.1:%d  db=%s\n" % (port, _tmpdb))

    try:
        st, body = cli.req("GET", "/health")
        expect(st == 200 and body.get("ok"), "1) /health 正常")

        st, body = cli.req("POST", "/v1/verify", {"v": 1, "code": CODE, "app": APP})
        expect(body.get("state") == "not_authorized" and body.get("reason") == "unregistered",
               "2) 未注册 → not_authorized(unregistered)")

        st, body = cli.req("POST", "/admin/activate",
                           {"code": CODE, "app": APP, "plan": "pro", "days": 365}, admin=True)
        expect(st == 200 and body.get("ok"), "3) 后台激活成功（远程激活的唯一动作）")

        st, body = cli.req("POST", "/v1/verify", {"v": 1, "code": CODE, "app": APP,
                                                 "nonce": "e2e-nonce"})
        token = body.get("token")
        expect(body.get("state") == "verified" and token, "4) 激活后 → verified + token")
        payload = client_verify(token, CODE, APP)
        expect(payload is not None, "4b) token 用客户端算法验签通过（两端一致）")
        expect(payload.get("p") == "pro", "4c) token 里带 plan=pro")

        st, body = cli.req("GET", "/v1/discovery?code=" + CODE)
        expect(st == 200 and body.get("state") == "verified", "5) discovery 返回 verified")
        pl = body.get("payload") or {}
        expect("tv.rexnow.app" in (pl.get("ret1") or []), "5b) payload.ret1 含 tv.rexnow.app")
        expect("flux.inchmade.app" in (pl.get("ret2") or []), "5c) payload.ret2 含 flux.inchmade.app")
        expect(set((body.get("blocks") or {}).keys()) >= {"block0", "block4"},
               "5d) blocks 含 block0..block4")

        st, body = cli.req("POST", "/admin/revoke", {"code": CODE}, admin=True)
        expect(body.get("revoked"), "6) 后台吊销")
        st, body = cli.req("POST", "/v1/verify", {"v": 1, "code": CODE, "app": APP})
        expect(body.get("state") == "not_authorized" and body.get("reason") == "revoked",
               "6b) 吊销后 → not_authorized(revoked)")
        st, body = cli.req("GET", "/v1/discovery?code=" + CODE)
        expect(st == 403, "6c) 吊销后 discovery 403")

        # 重新激活后测篡改/绑定
        cli.req("POST", "/admin/activate", {"code": CODE, "app": APP, "plan": "pro"}, admin=True)
        st, body = cli.req("POST", "/v1/verify", {"v": 1, "code": CODE, "app": APP})
        token = body["token"]
        p_seg, s_seg = token.split(".")
        body = bytearray(client_b64url_decode(p_seg))
        body[3] ^= 0x01
        bad = client_b64url_encode(bytes(body)) + "." + s_seg
        expect(bad != token and client_verify(bad, CODE, APP) is None,
               "7) 篡改 payload 一个字节 → 验签失败")
        expect(client_verify(token, "0" * 32, APP) is None, "8) 换机器码 → 绑定失败")
        expect(client_verify(token, CODE, "com.other.app") is None, "8b) 换 App → 绑定失败")

        # 越权检查：没 admin token 不能激活
        st, body = cli.req("POST", "/admin/activate", {"code": CODE, "app": APP})
        expect(st == 403, "9) 无 admin token → 403")

        # 库里确实有审计记录
        conn = sqlite3.connect(_tmpdb)
        n = conn.execute("SELECT COUNT(*) FROM audit").fetchone()[0]
        conn.close()
        expect(n >= 4, "10) 审计表已记录 %d 条动作" % n)

        print("\n全部通过：机器码 → 后台激活 → token → discovery → 吊销 → 篡改/绑定校验")
        return 0
    finally:
        httpd.shutdown()


if __name__ == "__main__":
    sys.exit(main())
