// Activation.mm —— 机器码 / 上报 / 远程激活落地（重建 + 可运行）
//
// 这条链在样本里的真实位置：
//   ① 采集指纹   apple_device_info       → 表 0x7a73f4，11 个字段（Device.mm）
//   ② 算机器码   shield 加密脚本（LocalCipher/CipherProvider）
//                宿主侧可见：hex 字母表 "0123456789ABCDEF"(0xd9f8f5)/"0123456789abcdef"(0xd9f8e4)、
//                32hex 常量 0xf6bca0 / 0xf6c040 / 0xf6c100 / 0xf6c1e0 …、
//                33 字节前缀常量 'j'+32hex（0xde4b94 / 0xf6bc20 …）
//   ③ 展示       pressed: 0xc2ad04 → 弹窗 0xc39584 → 剪贴板 0xc3f8e0
//   ④ 上报/校验  0xc47ec0 → verify_http_(0xf7d23d) / discovery_http_(0xf7d220) → http_send
//   ⑤ 落盘      keychain 键 token_saved(0xf7d1d5)，access=when_unlocked_device_only
//   ⑥ 闸门      verified → 0xace9c8 装 hook；否则 hook_not_authorized
//
// 机器码 = 设备指纹的确定性摘要（32 hex），所以"后台拿到这串就能远程激活"。

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"

// 内嵌 pepper：样本里对应某一枚 32hex 常量（0xf6bca0 = 3ea5291162a48b80a88f7ab24b79567e）
static NSString *const kMachinePepper = @"3ea5291162a48b80a88f7ab24b79567e";
static NSString *const kMachineSalt   = @"644f284b7956c8b68daa48d199bb4ae7"; // __cfstring #2 明文
static NSString *const kVerKey        = @"j4c9887df5817eedbefd57d0c98837e77"; // 33 字节模块 key

// 服务端地址：样本里由 verify_http_ / discovery_http_ 前缀 + host/path 拼出来
static NSString *const kVerifyURL     = @"https://bb.example.com/v1/verify";
static NSString *const kDiscoveryURL  = @"https://bb.example.com/v1/discovery";
static NSString *const kTokenKey      = @"token_saved";     // 样本 keychain 键名

#pragma mark - 机器码

static NSString *BBFingerprintCanonical(NSDictionary *info)
{
    NSArray *order = @[ @"hw.machine", @"model", @"os_name", @"os_version", @"os_build",
                        @"memory_bytes", @"cpu_count", @"active_cpu_count",
                        @"is_simulator", @"boot_time_unix" ];
    NSMutableString *s = [NSMutableString string];
    for (NSString *k in order) {
        id v = info[k];
        [s appendFormat:@"%@=%@;", k, v ?: @""];
    }
    return s;
}

static NSData *BBHMAC256(NSData *key, NSData *msg)
{
    unsigned char out[CC_SHA256_DIGEST_LENGTH] = {0};
    CCHmac(kCCHmacAlgSHA256, key.bytes, key.length, msg.bytes, msg.length, out);
    return [NSData dataWithBytes:out length:sizeof(out)];
}

// 32 位大写 hex（样本用 "0123456789ABCDEF" 表，0xd9f8f5）
static NSString *BBHexUpper(NSData *data)
{
    static const char *tab = "0123456789ABCDEF";
    const uint8_t *p = (const uint8_t *)data.bytes;
    NSMutableString *s = [NSMutableString stringWithCapacity:data.length * 2];
    for (NSUInteger i = 0; i < data.length; i++) {
        [s appendFormat:@"%c%c", tab[p[i] >> 4], tab[p[i] & 0x0F]];
    }
    return s;
}

NSString *bb_machine_code(void)
{
    if (kMachinePepper.length == 0) return @"";
    NSString *canonical = BBFingerprintCanonical(bb_device_info());
    NSData *key = [[kMachinePepper stringByAppendingString:kMachineSalt]
                   dataUsingEncoding:NSUTF8StringEncoding];
    NSData *mac = BBHMAC256(key, [canonical dataUsingEncoding:NSUTF8StringEncoding]);
    return BBHexUpper([mac subdataWithRange:NSMakeRange(0, 16)]);
}

NSString *bb_machine_code_display(void)
{
    NSString *raw = bb_machine_code();
    NSMutableArray *parts = [NSMutableArray array];
    for (NSUInteger i = 0; i + 4 <= raw.length; i += 4) {
        [parts addObject:[raw substringWithRange:NSMakeRange(i, 4)]];
    }
    return parts.count ? [parts componentsJoinedByString:@"-"] : raw;
}

#pragma mark - token 校验（客户端必须做的二次校验）

// base64url → NSData：样本用 base64url（`-` `_`），且不带 `=` 填充。
// 这里两步都要做，否则含 `_` 的 token 会被 NSData 解码器吞掉字节。
static NSData *BBBase64URLDecode(NSString *s)
{
    if (s.length == 0) return nil;
    NSString *t = [s stringByReplacingOccurrencesOfString:@"-" withString:@"+"];
    t = [t stringByReplacingOccurrencesOfString:@"_" withString:@"/"];
    while (t.length % 4) t = [t stringByAppendingString:@"="];
    return [[NSData alloc] initWithBase64EncodedString:t
                                               options:NSDataBase64DecodingIgnoreUnknownCharacters];
}

BOOL bb_verify_token(NSString *token, NSString *code, NSString *bundleId,
                     NSDictionary **outPayload)
{
    if (token.length == 0) return NO;
    NSArray<NSString *> *seg = [token componentsSeparatedByString:@"."];
    if (seg.count != 2) return NO;

    NSData *payload = BBBase64URLDecode(seg[0]);
    NSData *sig     = BBBase64URLDecode(seg[1]);
    if (payload == nil || sig == nil) return NO;

    NSData *expect = BBHMAC256([kVerKey dataUsingEncoding:NSUTF8StringEncoding], payload);
    if (![sig isEqualToData:expect]) return NO;

    NSDictionary *j = [NSJSONSerialization JSONObjectWithData:payload options:0 error:NULL];
    if (![j isKindOfClass:[NSDictionary class]]) return NO;

    id c = j[@"c"], app = j[@"a"];
    if (![c isKindOfClass:[NSString class]] || ![c isEqualToString:code]) return NO;
    if (bundleId && [app isKindOfClass:[NSString class]] &&
        ![app isEqualToString:bundleId]) return NO;

    double exp = [j[@"exp"] doubleValue];
    if (exp > 0 && exp < [[NSDate date] timeIntervalSince1970]) return NO;

    if (outPayload) *outPayload = j;
    return YES;
}

static BOOL BBLoadLocalToken(NSString *code, NSDictionary **payload)
{
    id handle = bb_keychain_open(@"BBTweak", @"token");
    NSString *tok = bb_keychain_get_string(handle, kTokenKey);
    if (![tok isKindOfClass:[NSString class]] || tok.length == 0) return NO;
    return bb_verify_token(tok, code, [[NSBundle mainBundle] bundleIdentifier], payload);
}

static void BBSaveToken(NSString *token)
{
    bb_keychain_set_string(bb_keychain_open(@"BBTweak", @"token"), kTokenKey, token,
                           BBKeychainWhenUnlockedDeviceOnly);
}

#pragma mark - 本地自签（默认不经过远程服务器）

// base64url 编码（不带 = 填充）
static NSString *BBBase64URLEncode(NSData *data)
{
    NSString *b64 = [data base64EncodedStringWithOptions:0];
    b64 = [b64 stringByReplacingOccurrencesOfString:@"+" withString:@"-"];
    b64 = [b64 stringByReplacingOccurrencesOfString:@"/" withString:@"_"];
    // 去掉 = 填充（纯 C，不依赖 mock SDK 方法）
    const char *utf8 = [b64 UTF8String];
    size_t len = strlen(utf8);
    while (len > 0 && utf8[len - 1] == '=') len--;
    return [[NSString alloc] initWithBytes:utf8 length:len encoding:NSUTF8StringEncoding];
}

// 用内嵌的 SIGN_KEY 本地签发 token，格式与服务端 issue_token 完全一致：
//   base64url(payload_json) + "." + base64url(HMAC-SHA256(SIGN_KEY, payload_json))
// bb_verify_token 用同一个 key 验签，自然通过。
static NSString *BBIssueLocalToken(NSString *code, NSString *bundleId)
{
    // 手动构建 JSON（key 按字母序，与服务端 sort_keys=True 对齐）
    // 不依赖 NSJSONWritingSortedKeys / NSMutableString stringWithString
    long long iat = (long long)[[NSDate date] timeIntervalSince1970];
    NSString *jsonStr = [NSString stringWithFormat:
        @"{\"a\":\"%@\",\"c\":\"%@\",\"exp\":0,\"iat\":%lld,\"n\":\"%@\",\"p\":\"pro\"}",
        bundleId ?: @"", code ?: @"", iat, [[NSUUID UUID] UUIDString]];
    NSData *body = [jsonStr dataUsingEncoding:NSUTF8StringEncoding];
    NSData *sig = BBHMAC256([kVerKey dataUsingEncoding:NSUTF8StringEncoding], body);
    return [NSString stringWithFormat:@"%@.%@",
            BBBase64URLEncode(body), BBBase64URLEncode(sig)];
}

#pragma mark - 上报 / 远程激活（手动触发时才用）

NSDictionary *bb_verify_with_backend(NSString *code, NSString **outToken)
{
    if (code.length == 0) return @{ @"state" : @"not_authorized" };

    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
    NSDictionary *body = @{
        @"v"     : @1,
        @"code"  : code,
        @"app"   : bid,
        @"ver"   : [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleShortVersionString"] ?: @"",
        @"build" : [[NSBundle mainBundle] objectForInfoDictionaryKey:@"CFBundleVersion"] ?: @"",
        @"nonce" : [[NSUUID UUID] UUIDString],
    };
    NSData *json = [NSJSONSerialization dataWithJSONObject:body options:0 error:NULL];

    NSDictionary *cfg = @{
        @"method"                : @"POST",
        @"url"                   : kVerifyURL,
        @"headers"               : @{ @"content-type" : @"application/json" },
        @"body"                  : [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] ?: @"" ,
        @"timeout_ms"            : @15000,
        @"verify_tls"            : @YES,
        @"retry_max_attempts"    : @3,
        @"retry_base_delay_ms"   : @500,
        @"retry_max_delay_ms"    : @8000,
        @"retry_transport_errors": @YES,
    };

    NSError *err = nil;
    NSData *resp = bb_http_send(cfg, &err);
    if (resp == nil) {
        return @{ @"state" : (err.code == -4 ? @"AS_E_TIMEOUT" : @"AS_E_HTTP_") };
    }

    id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
    if (![obj isKindOfClass:[NSDictionary class]]) return @{ @"state" : @"AS_E_HTTP_" };

    NSString *state = obj[@"state"] ?: @"not_authorized";
    NSString *token = obj[@"token"];
    if ([state isEqualToString:@"verified"] && [token isKindOfClass:[NSString class]] && token.length) {
        if (bb_verify_token(token, code, bid, NULL)) {
            BBSaveToken(token);
            if (outToken) *outToken = token;
            return obj;
        }
        return @{ @"state" : @"authorization_failed" };
    }
    return @{ @"state" : state };
}

// 拉 hook 配置（payload / block0..4）
NSDictionary *bb_fetch_discovery(NSString *code)
{
    NSString *url = [NSString stringWithFormat:@"%@?code=%@", kDiscoveryURL, code ?: @""];
    NSError *err = nil;
    NSData *resp = bb_http_send(@{ @"method" : @"GET", @"url" : url,
                                   @"timeout_ms" : @15000, @"verify_tls" : @YES }, &err);
    if (resp == nil) return nil;
    id obj = [NSJSONSerialization JSONObjectWithData:resp options:0 error:NULL];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

void bb_activation_keepalive(NSTimeInterval interval)
{
    static dispatch_source_t timer;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0,
                                       dispatch_get_global_queue(QOS_CLASS_UTILITY, 0));
        dispatch_source_set_timer(timer,
            dispatch_time(DISPATCH_TIME_NOW, (int64_t)(interval * NSEC_PER_SEC)),
            (uint64_t)(MAX(interval, 60) * NSEC_PER_SEC), (uint64_t)(5 * NSEC_PER_SEC));
        dispatch_source_set_event_handler(timer, ^{
            @autoreleasepool {
                // 默认模式：只查本地 token，不联网
                NSString *code = bb_machine_code();
                if (BBLoadLocalToken(code, NULL)) {
                    [[BBRuntime shared] installHooksIfAuthorized];      // hooks_installed
                } else {
                    // 本地 token 失效 → 重新本地签发
                    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
                    NSString *tok = BBIssueLocalToken(code, bid);
                    BBSaveToken(tok);
                    [[BBRuntime shared] installHooksIfAuthorized];
                }
            }
        });
        dispatch_resume(timer);
    });
}

#pragma mark - 启动入口（0xc47ec0 的分支次序）

int bb_activation_entry(NSString *code)
{
    if (code.length == 0) return BBAuthStateNotAuthorized;

    // ① 本地 token 有效 → verified（离线可用）
    if (BBLoadLocalToken(code, NULL)) return BBAuthStateVerified;

    // ② 默认：本地自签 token（不经过远程服务器）
    //    用内嵌的 SIGN_KEY 按与服务端相同的算法签发，bb_verify_token 自然验过。
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"";
    NSString *tok = BBIssueLocalToken(code, bid);
    if (bb_verify_token(tok, code, bid, NULL)) {
        BBSaveToken(tok);
        return BBAuthStateVerified;
    }

    // ③ 远程校验（仅在本地签发异常时才走，正常不会到这）
    NSDictionary *r = bb_verify_with_backend(code, NULL);
    NSString *state = r[@"state"];
    if ([state isEqualToString:@"verified"])           return BBAuthStateVerified;
    if ([state isEqualToString:@"authorization_failed"]) return BBAuthStateAuthorizationFailed;
    if ([state isEqualToString:@"AS_E_TIMEOUT"])       return BBAuthStateNotAuthorized;
    return BBAuthStateNotAuthorized;
}
