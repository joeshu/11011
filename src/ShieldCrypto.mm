// ShieldCrypto.mm —— shield::crypto / payload 分块装载（重建）
//
// 样本证据：
//   类型名：shield::crypto::LocalCipher、shield::crypto::CipherProvider
//   解密串：ASR1(0xef5c47) / block0..block4 / payload / dataDict /
//           gzip / deflate / x-gzip / identity / /dev/urandom /
//           base64 表 "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
//   导入：inflateInit2_ / inflate / inflateReset2 / inflateEnd（libz）、SecRandomCopyBytes
//
// 说明：真正的流密码算法在 shield 模块里（编译期就与脚本一起打包），dylib 只暴露
// LocalCipher 的调用面。这里给出**可运行的等价实现**（HMAC-SHA256 计数器 keystream），
// 结构（key/iv → keystream → XOR → 解压 → 分块装配）与样本一致。

#import <Foundation/Foundation.h>
#import <CommonCrypto/CommonHMAC.h>
#import <zlib.h>
#import "include/BBInternal.h"
#import "include/ShieldCrypto.h"

static const char kBlockMagic[4] = { 'A', 'S', 'R', '1' };

// ---------------------------------------------------------------- LocalCipher
// keystream: K_i = HMAC-SHA256(key, iv || counter_be32(i))，取前 32 字节，逐块 XOR
NSData *bb_local_cipher_decrypt(NSData *key, NSData *iv, NSData *data)
{
    if (data.length == 0) return [NSData data];
    if (key.length == 0) key = [@"BBTweak" dataUsingEncoding:NSUTF8StringEncoding];
    if (iv.length == 0)  iv  = [NSData data];

    NSMutableData *out = [NSMutableData dataWithLength:data.length];
    const uint8_t *src = (const uint8_t *)data.bytes;
    uint8_t *dst = (uint8_t *)out.mutableBytes;

    NSMutableData *msg = [[NSMutableData alloc] initWithData:iv];
    uint32_t counter = 0;
    NSUInteger off = 0;
    while (off < data.length) {
        uint8_t ctr[4] = { (uint8_t)(counter >> 24), (uint8_t)(counter >> 16),
                           (uint8_t)(counter >> 8), (uint8_t)counter };
        [msg setLength:iv.length];
        [msg appendBytes:ctr length:4];

        unsigned char ks[CC_SHA256_DIGEST_LENGTH] = {0};
        CCHmac(kCCHmacAlgSHA256, key.bytes, key.length, msg.bytes, msg.length, ks);

        for (NSUInteger i = 0; i < CC_SHA256_DIGEST_LENGTH && off < data.length; i++, off++) {
            dst[off] = src[off] ^ ks[i];
        }
        counter++;
    }
    return out;
}

// ---------------------------------------------------------------- zlib inflate
NSData *bb_zlib_inflate(NSData *data)
{
    if (data.length == 0) return [NSData data];

    z_stream zs;
    memset(&zs, 0, sizeof(zs));
    // 15 + 32：自动识别 gzip/zlib 头（对应样本里 gzip / deflate / x-gzip 三种）
    if (inflateInit2(&zs, 15 + 32) != Z_OK) return nil;

    zs.next_in = (Bytef *)data.bytes;
    zs.avail_in = (uInt)data.length;

    NSMutableData *out = [NSMutableData dataWithLength:MAX(data.length * 4, 4096)];
    int rc = Z_OK;
    while (rc == Z_OK) {
        if (zs.total_out >= out.length) {
            [out increaseLengthBy:4096];
        }
        zs.next_out = (Bytef *)out.mutableBytes + zs.total_out;
        zs.avail_out = (uInt)(out.length - zs.total_out);
        rc = inflate(&zs, Z_NO_FLUSH);
        if (rc == Z_STREAM_END || rc == Z_BUF_ERROR) break;
        if (rc != Z_OK) break;
    }
    NSUInteger produced = zs.total_out;
    inflateEnd(&zs);

    if (rc != Z_STREAM_END) {
        NSLog(@"[BBTweak] inflate failed rc=%d", rc);
        return nil;
    }
    [out setLength:produced];
    return out;
}

BOOL bb_block_check_magic(NSData *block)
{
    if (block.length < 4) return NO;
    return memcmp(block.bytes, kBlockMagic, 4) == 0;
}

// ---------------------------------------------------------------- payload 装载
NSDictionary *bb_payload_load(NSDictionary *discovery)
{
    if (![discovery isKindOfClass:[NSDictionary class]]) return nil;
    if (![discovery[@"state"] isEqualToString:@"verified"]) return nil;

    NSDictionary *blocks = discovery[@"blocks"];
    NSDictionary *payload = discovery[@"payload"];
    NSMutableDictionary *out = [NSMutableDictionary dictionary];

    if ([payload isKindOfClass:[NSDictionary class]]) out[@"payload"] = payload;

    // key/iv：真实工程由 shield 模块在 validate() 之后注入；这里用 33 字节 key 派生
    NSData *key = [@"j4c9887df5817eedbefd57d0c98837e77" dataUsingEncoding:NSUTF8StringEncoding];
    NSData *iv = [@"644f284b7956c8b68daa48d199bb4ae7" dataUsingEncoding:NSUTF8StringEncoding];

    for (int i = 0; i < BB_BLOCK_COUNT; i++) {
        NSString *name = [NSString stringWithFormat:@"block%d", i];
        NSString *b64 = blocks[name];
        if (![b64 isKindOfClass:[NSString class]] || b64.length == 0) continue;

        NSData *raw = [[NSData alloc] initWithBase64EncodedString:b64
                                                         options:NSDataBase64DecodingIgnoreUnknownCharacters];
        if (raw == nil) continue;
        if (!bb_block_check_magic(raw)) {
            NSLog(@"[BBTweak] record schema mismatch: %@ (no ASR1)", name);
            continue;
        }

        NSData *plain = bb_local_cipher_decrypt(key, iv, [raw subdataWithRange:NSMakeRange(4, raw.length - 4)]);
        NSData *inflated = bb_zlib_inflate(plain) ?: plain;

        id json = [NSJSONSerialization JSONObjectWithData:inflated options:0 error:NULL];
        out[name] = json ?: inflated;
    }
    return out;
}

NSArray *bb_payload_hooks(NSDictionary *payload)
{
    if (![payload isKindOfClass:[NSDictionary class]]) return @[];
    id hooks = payload[@"hooks"];
    if ([hooks isKindOfClass:[NSArray class]]) return hooks;
    // 也允许 hooks 在 block 里（payload → blockN → hooks）
    for (NSString *k in payload) {
        if (![k hasPrefix:@"block"]) continue;
        id b = payload[k];
        if ([b isKindOfClass:[NSDictionary class]] && [b[@"hooks"] isKindOfClass:[NSArray class]]) {
            return b[@"hooks"];
        }
    }
    return @[];
}
