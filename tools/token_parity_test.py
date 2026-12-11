#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""token_parity_test.py —— 校验「服务端签发」与「客户端校验」两端算法一致。

没有 iOS 设备时，这是唯一能把 Activation.mm 的 BBVerifyToken 与服务端
license_server.issue_token 对齐的手段：用 python 精确复刻客户端解码/校验逻辑，
跑 N 个随机 nonce，确认：

  1. base64url 解码（`-`→`+`、`_`→`/`、补 `=`）能还原服务端 payload；
  2. HMAC-SHA256(SIGN_KEY, payload) 与服务端签名逐字节一致；
  3. 机器码 / App / 到期 三项绑定判定生效；
  4. 任意字节篡改都被拒。

服务端实现直接从 server/license_server.py 导入，保证测的是同一份代码。
"""
import base64
import hashlib
import hmac
import json
import os
import random
import sys
import time

def b64u(b: bytes) -> str:
    """urlsafe base64，去掉填充（与服务端一致）。"""
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "server"))

import license_server as srv  # noqa: E402


# ---------------------------------------------------------------- 客户端复刻
def client_b64url_decode(s: str) -> bytes:
    t = s.replace("-", "+").replace("_", "/")
    while len(t) % 4:
        t += "="
    return base64.b64decode(t)


def client_verify(token: str, code: str, bundle_id: str, now=None):
    """等价于 Activation.mm 的 bb_verify_token()。返回 payload 或 None。"""
    if not token or token.count(".") != 1:
        return None
    p_seg, s_seg = token.split(".")
    payload = client_b64url_decode(p_seg)
    sig = client_b64url_decode(s_seg)
    expect = hmac.new(srv.SIGN_KEY, payload, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expect):
        return None
    j = json.loads(payload)
    if j.get("c") != code:
        return None
    if bundle_id and j.get("a") != bundle_id:
        return None
    now = now if now is not None else time.time()
    if j.get("exp") and j["exp"] < now:
        return None
    return j


def main():
    code = "3EA5291162A48B80A88F7AB24B79567E"
    app = "tv.rexnow.app"
    n = 500
    random.seed(20260311)

    ok_sign = ok_payload = 0
    has_underscore = has_dash = 0
    for i in range(n):
        nonce = "".join(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~")
                        for _ in range(random.randint(0, 24)))
        # 0 = 永久（payload 里 exp:0，客户端跳过到期判断）；否则为未来时间戳
        ttl = random.choice([0, 3600, 86400 * 365])
        exp = int(time.time()) + ttl if ttl else 0
        token, _ = srv.issue_token(code, app, random.choice(["basic", "pro"]), exp, nonce)
        has_underscore += "_" in token
        has_dash += "-" in token

        j = client_verify(token, code, app)
        if j is None:
            print("❌ 第 %d 个 token 客户端校验失败：%s" % (i, token[:60]))
            return 1
        ok_sign += 1
        if j["c"] == code and j["a"] == app:
            ok_payload += 1

        # 篡改必须失败：直接改 payload 的一个字节再重新编码
        # （按 base64 字符翻转不可靠——末位字符的填充位不参与解码，可能"改了等于没改"）
        p_seg, s_seg = token.split(".")
        body = bytearray(client_b64url_decode(p_seg))
        body[random.randrange(len(body))] ^= 0x01
        bad = b64u(bytes(body)) + "." + s_seg
        if bad == token:
            print("❌ 篡改后 token 未变化（测试自身有问题）")
            return 1
        if client_verify(bad, code, app) is not None:
            print("❌ 篡改未被发现：%s" % bad[:60])
            return 1
        # 换机器码必须失败
        if client_verify(token, "0" * 32, app) is not None:
            print("❌ 机器码绑定失效")
            return 1
        # 换 App 必须失败
        if client_verify(token, code, "com.other.app") is not None:
            print("❌ App 绑定失效")
            return 1
        # 过期必须失败
        if exp and client_verify(token, code, app, now=exp + 10) is not None:
            print("❌ 过期判定失效")
            return 1

    print("✅ %d 个 token 全部通过：签名一致 / 绑定生效 / 篡改被拒" % ok_sign)
    print("   其中含 '-' 的 %d 个、含 '_' 的 %d 个（base64url 两个字符都覆盖到了）"
          % (has_dash, has_underscore))
    print("   SIGN_KEY = %s" % srv.SIGN_KEY.decode())
    return 0


if __name__ == "__main__":
    sys.exit(main())
