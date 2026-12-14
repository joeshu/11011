#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""storekit_receipt_test.py —— 对拍 StoreKit2Bridge.mm 里的 ASN.1/PKCS#7 解析逻辑。

C 侧只做了编译检查（-fsyntax-only / -c），跑不了。这里用**同一套遍历算法**的 Python
实现，对构造出来的 PKCS#7 SignedData 做端到端验证：

  ① 正常收据 → 能定位 pkcs7-data 的 OCTET STRING → 拿到 payload JSON → 字段正确
  ② 非 PKCS#7 数据 → HasSignedDataOID 判否
  ③ 畸形长度（超界）→ 解析器不崩、返回失败
  ④ 深度炸弹（嵌套 200 层）→ 深度上限拦住
  ⑤ 证书抽取 → 从 [0] IMPLICIT SET 里拿到证书 DER

这套算法与 C 侧一一对应：
  ASN1ReadTag / ASN1ReadLength / ASN1ReadNode / ASN1NextChild
  HasSignedDataOID / FindPKCS7Data / CollectCertificates
"""
import base64
import hashlib
import hmac
import json
import struct
import sys

# ============================================================ 与 C 侧一一对应的 ASN.1 实现

OID_PKCS7_DATA   = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01])
OID_PKCS7_SIGNED = bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02])

TAG_INTEGER = 2
TAG_OCTET_STRING = 4
TAG_OID = 6
TAG_SEQUENCE = 16
TAG_SET = 17

CLS_UNIVERSAL, CLS_CONTEXT = 0, 2


class Tag:
    __slots__ = ("cls", "constructed", "number")

    def __init__(self, cls, constructed, number):
        self.cls, self.constructed, self.number = cls, constructed, number


class Node:
    __slots__ = ("tag", "value", "length", "raw", "raw_length")


def read_tag(p, i, n):
    """对应 ASN1ReadTag，返回 (Tag, 消耗字节) 或 (None, 0)"""
    if i >= n:
        return None, 0
    b = p[i]
    cls = (b & 0xC0) >> 6
    constructed = bool(b & 0x20)
    num = b & 0x1F
    used = 1
    if num == 0x1F:                       # 高 tag number
        num = 0
        while i + used < n:
            c = p[i + used]
            used += 1
            num = (num << 7) | (c & 0x7F)
            if not (c & 0x80):
                break
            if used > 5:
                return None, 0
    return Tag(cls, constructed, num), used


def read_length(p, i, n):
    """对应 ASN1ReadLength，返回 (length, 消耗字节, indefinite) 或 (0, 0, False)"""
    if i >= n:
        return 0, 0, False
    b = p[i]
    if not (b & 0x80):
        return b, 1, False
    cnt = b & 0x7F
    if cnt == 0:
        return 0, 1, True                 # BER 不定长
    if cnt > 4 or i + 1 + cnt > n:
        return 0, 0, False
    v = 0
    for k in range(cnt):
        v = (v << 8) | p[i + 1 + k]
    return v, 1 + cnt, False


def read_node(p, i, n):
    """对应 ASN1ReadNode"""
    tag, t = read_tag(p, i, n)
    if tag is None or i + t >= n:
        return None, 0
    length, l, indef = read_length(p, i + t, n)
    if l == 0:
        return None, 0
    hdr = t + l
    if indef:
        j = i + hdr
        while j + 1 < n:
            if p[j] == 0x00 and p[j + 1] == 0x00:
                break
            j += 1
        length = j - (i + hdr)
        node = Node()
        node.tag = tag
        node.value = p[i + hdr:i + hdr + length]
        node.length = length
        node.raw = p[i:i + hdr + length + 2]
        node.raw_length = hdr + length + 2
        return node, node.raw_length
    if i + hdr + length > n:
        return None, 0                    # 超界 → 失败
    node = Node()
    node.tag = tag
    node.value = p[i + hdr:i + hdr + length]
    node.length = length
    node.raw = p[i:i + hdr + length]
    node.raw_length = hdr + length
    return node, node.raw_length


def has_signed_data(p, depth=0):
    """对应 HasSignedDataOID"""
    if depth > 24:
        return False
    i, n = 0, len(p)
    while i < n:
        node, used = read_node(p, i, n)
        if node is None:
            return False
        i += used
        if node.tag.cls == CLS_UNIVERSAL and node.tag.number == TAG_OID \
                and node.value == OID_PKCS7_SIGNED:
            return True
        if node.tag.constructed and has_signed_data(node.value, depth + 1):
            return True
    return False


def find_pkcs7_data(p, depth=0):
    """对应 FindPKCS7Data，返回 payload bytes 或 None"""
    if depth > 24:
        return None
    i, n = 0, len(p)
    while i < n:
        node, used = read_node(p, i, n)
        if node is None:
            return None
        i += used

        if node.tag.cls == CLS_UNIVERSAL and node.tag.number == TAG_OID \
                and node.value == OID_PKCS7_DATA:
            # 紧跟的 [0] 里是 OCTET STRING
            ctx, u2 = read_node(p, i, n)
            if ctx is None:
                return None
            if ctx.tag.cls == CLS_CONTEXT and ctx.tag.number == 0:
                oct_node, _ = read_node(ctx.value, 0, len(ctx.value))
                if oct_node is not None and oct_node.tag.cls == CLS_UNIVERSAL \
                        and oct_node.tag.number == TAG_OCTET_STRING:
                    return oct_node.value
                return ctx.value           # 有的实现直接把内容放 [0]
            if ctx.tag.cls == CLS_UNIVERSAL and ctx.tag.number == TAG_OCTET_STRING:
                return ctx.value

        if node.tag.constructed:
            r = find_pkcs7_data(node.value, depth + 1)
            if r is not None:
                return r
    return None


def collect_certificates(p, depth=0, out=None):
    """对应 CollectCertificates"""
    if out is None:
        out = []
    if depth > 24 or len(out) >= 8:
        return out
    i, n = 0, len(p)
    while i < n:
        node, used = read_node(p, i, n)
        if node is None:
            return out
        i += used

        if node.tag.cls == CLS_CONTEXT and node.tag.number == 0 and node.tag.constructed:
            j, m = 0, len(node.value)
            certs_here = 0
            while j < m and len(out) < 8:
                cert, u2 = read_node(node.value, j, m)
                if cert is None:
                    break
                if cert.tag.cls == CLS_UNIVERSAL and cert.tag.number == TAG_SEQUENCE \
                        and cert.raw_length > 64:
                    out.append(cert.raw)
                    certs_here += 1
                    j += u2
                else:
                    break
            if certs_here:
                continue

        if node.tag.constructed:
            collect_certificates(node.value, depth + 1, out)
    return out


# ============================================================ DER 编码辅助（构造测试数据）

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, content):
    return bytes([tag]) + der_len(len(content)) + content


def der_int(v):
    b = v.to_bytes(max(1, (v.bit_length() + 7) // 8), "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return tlv(0x02, b)


def der_oid(raw):
    return tlv(0x06, raw)


def der_octet(b):
    return tlv(0x04, b)


def der_seq(*items):
    return tlv(0x30, b"".join(items))


def der_set(*items):
    return tlv(0x31, b"".join(items))


def der_ctx0(content, constructed=True):
    return bytes([0xA0 if constructed else 0x80]) + der_len(len(content)) + content


def build_receipt(payload_json: dict, certs=None) -> bytes:
    """构造一个结构合法的 PKCS#7 SignedData 收据（与 Apple 收据同构）"""
    payload = json.dumps(payload_json, separators=(",", ":")).encode()

    encap = der_seq(
        der_oid(OID_PKCS7_DATA),
        der_ctx0(der_octet(payload)),
    )

    certs = certs or [der_seq(tlv(0x02, b"\x01"), tlv(0x30, b"X" * 80))]  # 假证书 >64B
    parts = [
        der_int(1),                                  # version
        der_set(der_seq(der_oid(bytes([0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05])))),
        encap,
        der_ctx0(b"".join(certs)),                   # [0] certificates
        der_set(),                                   # signerInfos
    ]
    signed_data = der_seq(*parts)
    content_info = der_seq(
        der_oid(OID_PKCS7_SIGNED),
        der_ctx0(signed_data),
    )
    return content_info


# ============================================================ 测试

def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    return cond


def main():
    ok = True

    # 构造一份与真实收据同构的 payload
    tx = {
        "transaction_id": "2000000123456789",
        "original_transaction_id": "2000000123456789",
        "product_id": "com.bbtweak.pro.yearly",
        "purchase_date": "2024-01-31 07:12:34 Etc/GMT",
        "expires_date": "2099-12-31 23:59:59 Etc/GMT",
    }
    payload = {
        "bundle_id": "tv.rexnow.app",
        "in_app": [tx],
    }
    receipt = build_receipt(payload)

    print(f"构造收据: {len(receipt)} bytes")
    print(f"首 16 字节: {receipt[:16].hex()}")
    print()

    print("① 正常收据")
    ok &= check("识别为 PKCS#7 SignedData", has_signed_data(receipt))
    got = find_pkcs7_data(receipt)
    ok &= check("定位到 pkcs7-data", got is not None,
                f"payload {len(got) if got else 0} bytes" if got else "")
    if got:
        parsed = json.loads(got)
        ok &= check("payload 是合法 JSON", True)
        ok &= check("bundle_id 正确", parsed.get("bundle_id") == "tv.rexnow.app",
                    str(parsed.get("bundle_id")))
        ok &= check("in_app 有 1 条", len(parsed.get("in_app", [])) == 1)
        ok &= check("product_id 正确",
                    parsed["in_app"][0]["product_id"] == "com.bbtweak.pro.yearly")
        ok &= check("expires_date 正确",
                    parsed["in_app"][0]["expires_date"] == "2099-12-31 23:59:59 Etc/GMT")

    print("\n② 证书抽取")
    certs = collect_certificates(receipt)
    ok &= check("抽到证书", len(certs) >= 1, f"{len(certs)} 张, {len(certs[0]) if certs else 0}B")

    print("\n③ 非 PKCS#7 数据")
    junk = b"\x30\x0a\x02\x01\x01\x30\x05" + b"\x00" * 20
    ok &= check("getTypeID 判否", not has_signed_data(junk))
    ok &= check("取不到 payload", find_pkcs7_data(junk) is None)

    print("\n④ 畸形长度（声明 0xFFFFFFFF 但数据不足）")
    bad = bytes([0x30, 0x84, 0xFF, 0xFF, 0xFF, 0xFF]) + b"\x02\x01\x01"
    node, used = read_node(bad, 0, len(bad))
    ok &= check("解析器返回失败而非越界", node is None)

    print("\n⑤ 深度炸弹（嵌套 200 层 SEQUENCE）")
    bomb = b"\x02\x01\x01"
    for _ in range(200):
        bomb = der_seq(bomb)
    ok &= check("深度上限拦住（不崩）", find_pkcs7_data(bomb) is None)
    ok &= check("has_signed_data 也不崩", has_signed_data(bomb) is False)

    print("\n⑥ Apple 时间格式解析（对应 BBReceiptDateToMs）")
    import datetime

    def receipt_date_to_ms(s):
        for fmt in ("%Y-%m-%d %H:%M:%S Etc/GMT", "%Y-%m-%d %H:%M:%S"):
            try:
                dt = datetime.datetime.strptime(s, fmt).replace(tzinfo=datetime.timezone.utc)
                return int(dt.timestamp() * 1000)
            except ValueError:
                continue
        return 0

    ms = receipt_date_to_ms("2024-01-31 07:12:34 Etc/GMT")
    ok &= check("带 Etc/GMT 可解析", ms == 1706685154000, str(ms))
    ms2 = receipt_date_to_ms("2099-12-31 23:59:59 Etc/GMT")
    ok &= check("远期时间可解析", ms2 > 0, str(ms2))
    ok &= check("乱码返回 0", receipt_date_to_ms("not a date") == 0)

    print("\n⑦ 端到端：构造 → 解析 → 校验字段")
    r2 = build_receipt({
        "bundle_id": "tv.rexnow.app",
        "in_app": [
            dict(tx, expires_date="2020-01-01 00:00:00 Etc/GMT"),   # 已过期
            dict(tx, product_id="com.bbtweak.pro.monthly",
                 cancellation_date="2024-02-01 00:00:00 Etc/GMT"),   # 已退款
            dict(tx, product_id="com.bbtweak.lifetime",
                 expires_date=None),                                 # 买断
        ],
    })
    p2 = json.loads(find_pkcs7_data(r2))
    now_ms = 1706685154000
    valid, expired, revoked = 0, 0, 0
    for t in p2["in_app"]:
        if t.get("cancellation_date"):
            revoked += 1
            continue
        exp = receipt_date_to_ms(t["expires_date"]) if t.get("expires_date") else 0
        if exp > 0:
            if exp > now_ms:
                valid += 1
            else:
                expired += 1
        else:
            valid += 1
    ok &= check("识别 1 条有效（买断）", valid == 1, f"valid={valid}")
    ok &= check("识别 1 条过期", expired == 1, f"expired={expired}")
    ok &= check("识别 1 条退款", revoked == 1, f"revoked={revoked}")

    print()
    if ok:
        print("全部通过：ASN.1 定位 / payload 提取 / 证书抽取 / 畸形与深度防御 / 时间与状态判定")
        return 0
    print("有失败项")
    return 1


if __name__ == "__main__":
    sys.exit(main())
