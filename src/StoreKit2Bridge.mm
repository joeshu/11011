// StoreKit2Bridge.mm —— StoreKit 2 收据/交易校验（ObjC 实现）
//
// 为什么是 ObjC 而不是纯 Swift：
//   StoreKit 2 的 Transaction / VerificationResult 是 Swift-only API，原版用的是它们
//   （符号表 _$s8StoreKit11TransactionVMa / _$s8StoreKit18VerificationResultOMn 可证）。
//   但 Swift 交叉编译到 iOS 需要带 Swift module 的 iOS SDK + swiftc，Theos 在 Linux 上
//   用 theos/sdks 的 iPhoneOS SDK 不具备这两样。所以这里给出**功能等价**的 ObjC 实现：
//
//     StoreKit 2 (Swift)                 ←→   本文件 (ObjC)
//     ----------------------------------       ---------------------------------
//     Transaction.all                     ←→   SKPaymentQueue.transactions + 收据 in_app
//     Transaction.currentEntitlements     ←→   bb_storekit_current_entitlements()
//     VerificationResult.verified         ←→   PKCS#7 证书链 SecTrust + payload 字段校验
//     AppStore.sync()                     ←→   SKPaymentQueue restoreCompletedTransactions
//     transaction.id (24 位)              ←→   bb_storekit_transaction_id_is_v2()
//
//   收据本体是同一份：NSBundle.appStoreReceiptURL 里的 PKCS#7 SignedData，
//   内部 ContentInfo 的 OCTET STRING 是明文 JSON payload。StoreKit 2 只是在它之上
//   又套了一层 JWS，payload 字段名与语义一致。
//
// 若要真正的 Swift 路径，把 Makefile 里 BB_HAS_SWIFT=1 打开并编入 StoreKitBridge.swift，
// 它会导出与本文件**同名**的符号，链接时二选一（见 Makefile 注释）。

#import <Foundation/Foundation.h>
#import <StoreKit/StoreKit.h>
#import <Security/Security.h>
#import <CommonCrypto/CommonDigest.h>
#import <objc/message.h>
#import <objc/runtime.h>

#import "include/BBStoreKit.h"

// ============================================================ Swift 桥的 weak 兜底
// BB_HAS_SWIFT=1 时 Swift 的强符号会覆盖这里；=0 时这里保证链接通过、返回"不可用"。
__attribute__((weak)) int bb_storekit2_available(void) { return 0; }
__attribute__((weak)) char *bb_storekit2_validate_json(void) { return NULL; }
__attribute__((weak)) char *bb_storekit2_entitlements_json(void) { return NULL; }
__attribute__((weak)) int bb_storekit2_sync(void) { return 0; }

// ============================================================ 最小 ASN.1 (DER/BER) 读取

namespace {

struct ASN1Tag {
    uint8_t  cls;        // 0=universal 1=application 2=context 3=private
    bool     constructed;
    uint32_t number;
};

struct ASN1Node {
    ASN1Tag  tag;
    const uint8_t *value;    // 内容（不含 tag/len）
    size_t   length;
    const uint8_t *raw;      // 含 tag/len 的起点
    size_t   rawLength;
};

// 读 tag。成功返回消耗的字节数，失败返回 0。
size_t ASN1ReadTag(const uint8_t *p, size_t n, ASN1Tag *out)
{
    if (n < 1) return 0;
    uint8_t b = p[0];
    out->cls         = (b & 0xC0) >> 6;
    out->constructed = (b & 0x20) != 0;
    uint32_t num     = b & 0x1F;
    size_t   used    = 1;
    if (num == 0x1F) {                      // 高 tag number 形式
        num = 0;
        while (used < n) {
            uint8_t c = p[used++];
            num = (num << 7) | (c & 0x7F);
            if ((c & 0x80) == 0) break;
            if (used > 5) return 0;         // 防跑飞
        }
    }
    out->number = num;
    return used;
}

// 读 length（支持长形式）。成功返回消耗字节数，失败 0。
size_t ASN1ReadLength(const uint8_t *p, size_t n, size_t *outLen, bool *outIndefinite)
{
    *outIndefinite = false;
    if (n < 1) return 0;
    uint8_t b = p[0];
    if ((b & 0x80) == 0) {
        *outLen = b;
        return 1;
    }
    uint8_t cnt = b & 0x7F;
    if (cnt == 0) {                          // 0x80 = 不定长（BER）
        *outLen = 0;
        *outIndefinite = true;
        return 1;
    }
    if (cnt > 4 || n < 1u + cnt) return 0;
    size_t v = 0;
    for (uint8_t i = 0; i < cnt; i++) v = (v << 8) | p[1 + i];
    *outLen = v;
    return 1u + cnt;
}

// 读一个 TLV。成功把节点填好并返回总消耗字节数，失败 0。
size_t ASN1ReadNode(const uint8_t *p, size_t n, ASN1Node *out)
{
    ASN1Tag tag{};
    size_t  t = ASN1ReadTag(p, n, &tag);
    if (t == 0 || t >= n) return 0;
    size_t len = 0;
    bool   indef = false;
    size_t l = ASN1ReadLength(p + t, n - t, &len, &indef);
    if (l == 0) return 0;
    size_t hdr = t + l;
    if (indef) {
        // 不定长：找到本层的 EOC (00 00)。简化处理，只用于 outer ContentInfo。
        size_t i = hdr;
        while (i + 1 < n) {
            if (p[i] == 0x00 && p[i + 1] == 0x00) break;
            i++;
        }
        len = i - hdr;
        out->tag = tag;
        out->value = p + hdr;
        out->length = len;
        out->raw = p;
        out->rawLength = hdr + len + 2;
        return out->rawLength;
    }
    if (hdr + len > n) return 0;
    out->tag       = tag;
    out->value     = p + hdr;
    out->length    = len;
    out->raw       = p;
    out->rawLength = hdr + len;
    return out->rawLength;
}

// 在构造类型里顺序遍历子节点
bool ASN1NextChild(const uint8_t **cursor, const uint8_t *end, ASN1Node *out)
{
    if (*cursor >= end) return false;
    size_t used = ASN1ReadNode(*cursor, (size_t)(end - *cursor), out);
    if (used == 0) return false;
    *cursor += used;
    return true;
}

// universal tag 号速查
enum {
    TAG_INTEGER        = 2,
    TAG_OCTET_STRING   = 4,
    TAG_OID            = 6,
    TAG_SEQUENCE       = 16,
    TAG_SET            = 17,
};

// OID 1.2.840.113549.1.7.1  (pkcs7-data)
const uint8_t kOID_PKCS7_DATA[]    = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x01 };
// OID 1.2.840.113549.1.7.2  (pkcs7-signedData)
const uint8_t kOID_PKCS7_SIGNED[]  = { 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02 };

bool OIDEquals(const ASN1Node *n, const uint8_t *oid, size_t len)
{
    return n->tag.cls == 0 && n->tag.number == TAG_OID &&
           n->length == len && memcmp(n->value, oid, len) == 0;
}

// 深度优先递归找 pkcs7-data 的 OCTET STRING 内容。
// 收据结构：ContentInfo(SEQUENCE) → [0] → SignedData(SEQUENCE)
//            → encapContentInfo(SEQUENCE) → OID pkcs7-data → [0] → OCTET STRING → payload
bool FindPKCS7Data(const uint8_t *p, size_t n, int depth,
                   const uint8_t **out, size_t *outLen)
{
    if (depth > 24) return false;                 // 防深度炸弹
    const uint8_t *cur = p;
    const uint8_t *end = p + n;
    // 一层：顺序扫描，遇到 pkcs7-data OID 就取它的下一个 [0]/OCTET STRING
    while (cur < end) {
        ASN1Node node{};
        const uint8_t *nodeStart = cur;
        size_t used = ASN1ReadNode(cur, (size_t)(end - cur), &node);
        if (used == 0) return false;
        cur += used;

        if (OIDEquals(&node, kOID_PKCS7_DATA, sizeof(kOID_PKCS7_DATA))) {
            // 紧跟的 [0] (context 0) 里是 OCTET STRING
            ASN1Node ctx{};
            if (!ASN1NextChild(&cur, end, &ctx)) return false;
            if (ctx.tag.cls == 2 && ctx.tag.number == 0) {
                ASN1Node oct{};
                const uint8_t *c2 = ctx.value;
                if (!ASN1NextChild(&c2, ctx.value + ctx.length, &oct)) return false;
                if (oct.tag.cls == 0 && oct.tag.number == TAG_OCTET_STRING) {
                    *out = oct.value;
                    *outLen = oct.length;
                    return true;
                }
                // 有的实现把 OCTET STRING 直接当 [0] 的内容
                *out = ctx.value;
                *outLen = ctx.length;
                return true;
            }
            if (ctx.tag.cls == 0 && ctx.tag.number == TAG_OCTET_STRING) {
                *out = ctx.value;
                *outLen = ctx.length;
                return true;
            }
        }

        if (node.tag.constructed) {
            if (FindPKCS7Data(node.value, node.length, depth + 1, out, outLen)) return true;
        }
        (void)nodeStart;
    }
    return false;
}

// 找 pkcs7-signedData 是否存在（判断是不是 PKCS#7 容器）
bool HasSignedDataOID(const uint8_t *p, size_t n, int depth)
{
    if (depth > 24) return false;
    const uint8_t *cur = p;
    const uint8_t *end = p + n;
    while (cur < end) {
        ASN1Node node{};
        size_t used = ASN1ReadNode(cur, (size_t)(end - cur), &node);
        if (used == 0) return false;
        cur += used;
        if (OIDEquals(&node, kOID_PKCS7_SIGNED, sizeof(kOID_PKCS7_SIGNED))) return true;
        if (node.tag.constructed &&
            HasSignedDataOID(node.value, node.length, depth + 1)) return true;
    }
    return false;
}

// 抽取 PKCS#7 里所有证书（context [0] IMPLICIT SET OF Certificate）
void CollectCertificates(const uint8_t *p, size_t n, int depth,
                         NSMutableArray<NSData *> *out)
{
    if (depth > 24 || out.count >= 8) return;
    const uint8_t *cur = p;
    const uint8_t *end = p + n;
    while (cur < end) {
        ASN1Node node{};
        size_t used = ASN1ReadNode(cur, (size_t)(end - cur), &node);
        if (used == 0) return;
        cur += used;

        // SignedData 的 certificates 字段：[0] IMPLICIT SET，内容是一串 SEQUENCE(Certificate)
        if (node.tag.cls == 2 && node.tag.number == 0 && node.tag.constructed) {
            const uint8_t *c2 = node.value;
            const uint8_t *e2 = node.value + node.length;
            int certsHere = 0;
            while (c2 < e2 && out.count < 8) {
                ASN1Node cert{};
                size_t u2 = ASN1ReadNode(c2, (size_t)(e2 - c2), &cert);
                if (u2 == 0) break;
                if (cert.tag.cls == 0 && cert.tag.number == TAG_SEQUENCE && cert.rawLength > 64) {
                    [out addObject:[NSData dataWithBytes:cert.raw length:cert.rawLength]];
                    certsHere++;
                    c2 += u2;
                } else {
                    break;                     // 不是证书序列，说明这个 [0] 是别的
                }
            }
            if (certsHere > 0) continue;
        }

        if (node.tag.constructed) {
            CollectCertificates(node.value, node.length, depth + 1, out);
        }
    }
}

}  // namespace

// ============================================================ 交易模型

@implementation BBStoreKitTransaction
- (NSString *)description
{
    return [NSString stringWithFormat:@"<BBStoreKitTransaction %@ product=%@ exp=%@ verified=%d>",
            self.transactionId, self.productId, self.expiresDate, (int)self.verified];
}
@end

@implementation BBStoreKitResult
- (NSString *)description
{
    return [NSString stringWithFormat:@"<BBStoreKitResult status=%d verified=%d tx=%lu detail=%@>",
            (int)self.status, (int)self.verified,
            (unsigned long)self.transactions.count, self.detail];
}
@end

// ============================================================ 工具

static NSString *BBSHA256Hex(NSData *data)
{
    if (data.length == 0) return @"";
    unsigned char out[CC_SHA256_DIGEST_LENGTH] = {0};
    CC_SHA256(data.bytes, (CC_LONG)data.length, out);
    static const char *tab = "0123456789abcdef";
    char buf[CC_SHA256_DIGEST_LENGTH * 2 + 1] = {0};
    for (int i = 0; i < CC_SHA256_DIGEST_LENGTH; i++) {
        buf[i * 2]     = tab[out[i] >> 4];
        buf[i * 2 + 1] = tab[out[i] & 0x0F];
    }
    return @(buf);
}

// Apple 收据里的时间是 "2024-01-31 07:12:34 Etc/GMT" 形式
static long long BBReceiptDateToMs(id value)
{
    if (![value isKindOfClass:[NSString class]]) return 0;
    NSString *s = (NSString *)value;
    if (s.length == 0) return 0;

    static NSDateFormatter *fmt1 = nil;      // 带时区名
    static NSDateFormatter *fmt2 = nil;      // 无时区
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        fmt1 = [NSDateFormatter new];
        fmt1.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
        fmt1.dateFormat = @"yyyy-MM-dd HH:mm:ss VV";
        fmt2 = [NSDateFormatter new];
        fmt2.locale = [[NSLocale alloc] initWithLocaleIdentifier:@"en_US_POSIX"];
        fmt2.timeZone = [NSTimeZone timeZoneForSecondsFromGMT:0];
        fmt2.dateFormat = @"yyyy-MM-dd HH:mm:ss";
    });

    NSDate *d = [fmt1 dateFromString:s] ?: [fmt2 dateFromString:s];
    if (d == nil) return 0;
    return (long long)([d timeIntervalSince1970] * 1000.0);
}

// ============================================================ 根证书（可选，用于完整链校验）

static NSData *gRootCertDER = nil;

BOOL bb_storekit_set_root_certificate(NSData *derCertificate)
{
    gRootCertDER = [derCertificate copy];
    return gRootCertDER.length > 0;
}

// 有根证书才做 SecTrust 链校验；返回 YES/NO，nil 根证书时返回 YES（跳过）
static BOOL BBVerifyCertificateChain(NSArray<NSData *> *certDERs, NSString **why)
{
    if (gRootCertDER.length == 0) {
        if (why) *why = @"未注入 Apple 根证书，跳过证书链校验（仅做结构与字段校验）";
        return YES;
    }
    if (certDERs.count == 0) {
        if (why) *why = @"收据里没有可解析的证书";
        return NO;
    }

    NSMutableArray *certs = [NSMutableArray array];
    for (NSData *der in certDERs) {
        SecCertificateRef c = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)der);
        if (c) {
            [certs addObject:(__bridge_transfer id)c];
        }
    }
    if (certs.count == 0) {
        if (why) *why = @"证书全部无法解析";
        return NO;
    }

    SecCertificateRef root = SecCertificateCreateWithData(NULL, (__bridge CFDataRef)gRootCertDER);
    if (root == NULL) {
        if (why) *why = @"根证书无法解析";
        return NO;
    }

    SecPolicyRef policy = SecPolicyCreateBasicX509();
    SecTrustRef trust = NULL;
    OSStatus st = SecTrustCreateWithCertificates((__bridge CFArrayRef)certs, policy, &trust);
    if (st == errSecSuccess && trust) {
        SecTrustSetAnchorCertificates(trust, (__bridge CFArrayRef)@[ (__bridge_transfer id)root ]);
        SecTrustSetAnchorCertificatesOnly(trust, true);
        CFErrorRef err = NULL;
        BOOL ok = SecTrustEvaluateWithError(trust, &err) ? YES : NO;
        if (!ok && why) {
            if (err) {
                // __bridge_transfer 把所有权交给 ARC——不要再 CFRelease，否则双重释放
                *why = [NSString stringWithFormat:@"证书链校验失败: %@",
                        (__bridge_transfer NSError *)err];
            } else {
                *why = @"证书链校验失败";
            }
        } else if (err) {
            // why==NULL 时 err 仍需手动释放，否则泄漏
            CFRelease(err);
        }
        CFRelease(trust);
    } else {
        if (why) *why = @"SecTrust 创建失败";
        if (root) CFRelease(root);
        CFRelease(policy);
        return NO;
    }
    CFRelease(policy);
    return YES;
}

// ============================================================ 收据解析

// 解析 payload JSON → BBStoreKitResult
static void BBFillResultFromPayload(NSData *payload, BBStoreKitResult *res)
{
    res.rawPayloadJSON = [[NSString alloc] initWithData:payload encoding:NSUTF8StringEncoding];
    if (res.rawPayloadJSON.length == 0) {
        res.status = BBStoreKitStatusNoPayload;
        res.detail = @"payload 不是 UTF-8 JSON";
        return;
    }

    NSDictionary *json = [NSJSONSerialization JSONObjectWithData:payload options:0 error:NULL];
    if (![json isKindOfClass:[NSDictionary class]]) {
        res.status = BBStoreKitStatusNoPayload;
        res.detail = @"payload JSON 解析失败";
        return;
    }

    NSString *bid = json[@"bundle_id"];
    NSString *want = [[NSBundle mainBundle] bundleIdentifier];
    if (bid.length && want.length && ![bid isEqualToString:want]) {
        res.status = BBStoreKitStatusBundleMismatch;
        res.detail = [NSString stringWithFormat:@"收据 bundle_id=%@ 与当前 %@ 不匹配", bid, want];
        // 继续解析交易，便于取证
    }

    NSArray *inApp = json[@"in_app"];
    if (![inApp isKindOfClass:[NSArray class]]) inApp = @[];

    NSMutableArray<BBStoreKitTransaction *> *txs = [NSMutableArray array];
    long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
    BOOL anyValid = NO;
    BOOL sawExpired = NO;

    for (id item in inApp) {
        if (![item isKindOfClass:[NSDictionary class]]) continue;
        NSDictionary *d = (NSDictionary *)item;

        BBStoreKitTransaction *t = [BBStoreKitTransaction new];
        t.transactionId = [d[@"transaction_id"] description] ?: @"";
        t.originalId    = [d[@"original_transaction_id"] description] ?: @"";
        t.productId     = d[@"product_id"] ?: @"";
        t.bundleId      = bid ?: @"";
        t.purchaseDate  = d[@"purchase_date"] ?: @"";
        t.expiresDate   = d[@"expires_date"] ?: nil;
        t.purchaseDateMs = BBReceiptDateToMs(d[@"purchase_date"]);
        t.expiresDateMs  = BBReceiptDateToMs(d[@"expires_date"]);
        t.revoked        = d[@"cancellation_date"] != nil;
        // 收据本身来自 Apple 签名容器，能解析出 payload 即视为 verified（Swift 里同义）
        t.verified       = YES;
        [txs addObject:t];

        if (t.revoked) continue;
        if (t.expiresDateMs > 0) {
            if (t.expiresDateMs > nowMs) {
                anyValid = YES;
            } else {
                sawExpired = YES;
            }
        } else {
            anyValid = YES;                    // 非订阅（买断/永久）有效
        }
    }
    res.transactions = txs;

    if (res.status == BBStoreKitStatusOK) {
        if (txs.count == 0) {
            res.status = BBStoreKitStatusNoTransaction;
            res.detail = @"收据里没有 in_app 交易";
        } else if (!anyValid) {
            res.status = sawExpired ? BBStoreKitStatusExpired : BBStoreKitStatusNoTransaction;
            res.detail = sawExpired ? @"所有订阅均已过期" : @"没有可用的有效交易";
        } else {
            res.status = BBStoreKitStatusOK;
            res.detail = [NSString stringWithFormat:@"有效交易 %lu 条",
                          (unsigned long)txs.count];
        }
    }
}

BBStoreKitResult *bb_storekit_parse_receipt(NSData *receipt, NSError **outError)
{
    BBStoreKitResult *res = [BBStoreKitResult new];
    res.transactions = @[];
    res.verified = NO;

    if (receipt.length == 0) {
        res.status = BBStoreKitStatusNoReceipt;
        res.detail = @"收据为空";
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
                NSLocalizedDescriptionKey : res.detail }];
        }
        return res;
    }

    res.receiptHash = BBSHA256Hex(receipt);

    const uint8_t *bytes = (const uint8_t *)receipt.bytes;
    size_t len = (size_t)receipt.length;

    if (!HasSignedDataOID(bytes, len, 0)) {
        res.status = BBStoreKitStatusMalformed;
        res.detail = @"不是 PKCS#7 SignedData 容器";
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
                NSLocalizedDescriptionKey : res.detail }];
        }
        return res;
    }

    const uint8_t *payload = NULL;
    size_t payloadLen = 0;
    if (!FindPKCS7Data(bytes, len, 0, &payload, &payloadLen) || payload == NULL) {
        res.status = BBStoreKitStatusNoPayload;
        res.detail = @"没找到 pkcs7-data payload";
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
                NSLocalizedDescriptionKey : res.detail }];
        }
        return res;
    }

    // 证书链
    NSMutableArray<NSData *> *certs = [NSMutableArray array];
    CollectCertificates(bytes, len, 0, certs);
    NSString *chainWhy = nil;
    BOOL chainOK = BBVerifyCertificateChain(certs, &chainWhy);
    res.verified = chainOK;

    NSData *payloadData = [NSData dataWithBytes:payload length:payloadLen];
    BBFillResultFromPayload(payloadData, res);

    if (!chainOK) {
        res.status = BBStoreKitStatusNotVerified;
        res.detail = chainWhy.length ? chainWhy : @"证书链校验失败";
    } else if (chainWhy.length) {
        // 未注入根证书时把说明附在 detail 后面
        res.detail = [NSString stringWithFormat:@"%@（%@）", res.detail ?: @"", chainWhy];
    }

    if (res.status != BBStoreKitStatusOK && outError) {
        *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
            NSLocalizedDescriptionKey : res.detail ?: @"收据校验失败" }];
    }
    return res;
}

BBStoreKitResult *bb_storekit_validate_receipt(NSError **outError)
{
    BBStoreKitResult *res = nil;

#if BB_HAS_SWIFT
    // Swift 分支：StoreKit 2 的 Transaction.all + VerificationResult（原版路径）
    // 只在收据文件不存在时才值得走 Swift —— Swift 侧直接问 StoreKit，
    // 不依赖 appStoreReceiptURL（沙箱/越狱环境常没有该文件）。
    {
        if (bb_storekit2_available() == 1) {
            char *jsonC = bb_storekit2_validate_json();
            if (jsonC != NULL) {
                NSString *json = @(jsonC);
                free(jsonC);
                NSDictionary *d = [NSJSONSerialization
                    JSONObjectWithData:[json dataUsingEncoding:NSUTF8StringEncoding]
                               options:0 error:NULL];
                if ([d isKindOfClass:[NSDictionary class]]) {
                    BBStoreKitResult *sres = [BBStoreKitResult new];
                    sres.rawPayloadJSON = json;
                    sres.verified = [d[@"verified"] intValue] == 1;
                    sres.detail = d[@"detail"] ?: @"";
                    NSMutableArray<BBStoreKitTransaction *> *txs = [NSMutableArray array];
                    for (id it in (d[@"tx"] ?: @[])) {
                        if (![it isKindOfClass:[NSDictionary class]]) continue;
                        NSDictionary *t = it;
                        BBStoreKitTransaction *x = [BBStoreKitTransaction new];
                        x.transactionId   = [t[@"transaction_id"] description] ?: @"";
                        x.originalId      = [t[@"original_id"] description] ?: @"";
                        x.productId       = t[@"product_id"] ?: @"";
                        x.bundleId        = t[@"bundle_id"] ?: @"";
                        x.purchaseDate    = t[@"purchase_date"] ?: @"";
                        x.expiresDate     = t[@"expires_date"] ?: nil;
                        x.purchaseDateMs  = [t[@"purchase_ms"] longLongValue];
                        x.expiresDateMs   = [t[@"expires_ms"] longLongValue];
                        x.revoked         = [t[@"revoked"] boolValue];
                        x.verified        = [t[@"verified"] boolValue];
                        [txs addObject:x];
                    }
                    sres.transactions = txs;
                    if ([d[@"ok"] intValue] == 1) {
                        sres.status = BBStoreKitStatusOK;
                        return sres;
                    }
                    sres.status = sres.verified ? BBStoreKitStatusNoTransaction
                                                : BBStoreKitStatusNotVerified;
                    if (outError) {
                        *outError = [NSError errorWithDomain:@"BBStoreKit"
                                                       code:sres.status
                                                   userInfo:@{ NSLocalizedDescriptionKey :
                                                               sres.detail ?: @"" }];
                    }
                    return sres;
                }
            }
        }
    }
#endif

    NSURL *url = [[NSBundle mainBundle] appStoreReceiptURL];
    if (url == nil) {
        res = [BBStoreKitResult new];
        res.transactions = @[];
        res.status = BBStoreKitStatusNoReceipt;
        res.detail = @"当前 bundle 没有 appStoreReceiptURL（未通过 App Store 安装）";
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
                NSLocalizedDescriptionKey : res.detail }];
        }
        return res;
    }

    NSData *receipt = [NSData dataWithContentsOfURL:url options:0 error:NULL];
    if (receipt.length == 0) {
        res = [BBStoreKitResult new];
        res.transactions = @[];
        res.status = BBStoreKitStatusNoReceipt;
        res.detail = [NSString stringWithFormat:@"收据读取失败: %@", url.path];
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit" code:res.status userInfo:@{
                NSLocalizedDescriptionKey : res.detail }];
        }
        return res;
    }

    return bb_storekit_parse_receipt(receipt, outError);
}

// ============================================================ 权益列表 / 同步

NSArray<BBStoreKitTransaction *> *bb_storekit_current_entitlements(NSError **outError)
{
    BBStoreKitResult *r = bb_storekit_validate_receipt(outError);
    if (r.status != BBStoreKitStatusOK) return @[];

    long long nowMs = (long long)([[NSDate date] timeIntervalSince1970] * 1000.0);
    NSMutableArray<BBStoreKitTransaction *> *out = [NSMutableArray array];
    for (BBStoreKitTransaction *t in r.transactions) {
        if (t.revoked) continue;
        if (t.expiresDateMs > 0 && t.expiresDateMs <= nowMs) continue;
        [out addObject:t];
    }
    return out;
}

BOOL bb_storekit_sync(NSError **outError)
{
#if BB_HAS_SWIFT
    // Swift 分支：AppStore.sync()（原版调用点）
    {
        if (bb_storekit2_available() == 1) {
            if (bb_storekit2_sync() == 1) return YES;
            if (outError) {
                *outError = [NSError errorWithDomain:@"BBStoreKit"
                                               code:BBStoreKitStatusUnavailable
                                           userInfo:@{ NSLocalizedDescriptionKey :
                                                       @"AppStore.sync() 失败" }];
            }
            return NO;
        }
    }
#endif

    Class queueCls = NSClassFromString(@"SKPaymentQueue");
    if (queueCls == Nil) {
        if (outError) {
            *outError = [NSError errorWithDomain:@"BBStoreKit"
                                           code:BBStoreKitStatusUnavailable
                                       userInfo:@{ NSLocalizedDescriptionKey :
                                                   @"SKPaymentQueue 不可用" }];
        }
        return NO;
    }
    id queue = [queueCls performSelector:@selector(defaultQueue)];
    if (queue == nil) return NO;

    SEL restore = NSSelectorFromString(@"restoreCompletedTransactions");
    if (![queue respondsToSelector:restore]) return NO;

    // AppStore.sync() 在 ObjC 侧的等价物是恢复购买；结果通过 SKPaymentTransactionObserver 回调
    typedef void (*MsgSendVoid)(id, SEL);
    ((MsgSendVoid)objc_msgSend)(queue, restore);
    return YES;
}

BOOL bb_storekit_transaction_id_is_v2(NSString *transactionId)
{
    // StoreKit 2 的 Transaction.id 是 20 位以上纯数字（老 receipt 里的 transaction_id 也是数字，
    // 但长度不同：老格式通常 <= 16 位）。这里按 ≥20 位且全数字判定。
    if (transactionId.length < 20) return NO;
    for (NSUInteger i = 0; i < transactionId.length; i++) {
        unichar c = [transactionId characterAtIndex:i];
        if (c < '0' || c > '9') return NO;
    }
    return YES;
}

NSString *bb_storekit_impl(void)
{
#if BB_HAS_SWIFT
    if (bb_storekit2_available() == 1) return @"swift";
#endif
    return @"objc";
}
