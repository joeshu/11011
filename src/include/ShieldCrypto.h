// ShieldCrypto.h —— shield::crypto 与 payload 分块装载（重建）
#pragma once
#import <Foundation/Foundation.h>

// payload / dataDict / block0..block4（样本分块结构）
//   block 内容 = zlib(deflate) 压缩 + LocalCipher 流加密
//   解密后是 as_vm 字节码或 hook 清单（script JSON）
#define BB_BLOCK_COUNT 5

#ifdef __cplusplus
extern "C" {
#endif

// LocalCipher：样本里是 CipherProvider 产出的流密码；这里等价实现为
// AES-CTR 形态的 keystream（key/iv 来自 shield 模块，长度 32/16）
NSData *bb_local_cipher_decrypt(NSData *key, NSData *iv, NSData *data);

// zlib 解压（对应导入的 inflateInit2_ / inflate / inflateReset2 / inflateEnd）
NSData *bb_zlib_inflate(NSData *data);

// 校验分块头 "ASR1"（样本解密串 0xef5c47）
BOOL bb_block_check_magic(NSData *block);

// 把一个 discovery 响应拆成 payload 与 block[0..4]，逐块解密 + 解压
NSDictionary *bb_payload_load(NSDictionary *discovery);

// hook 清单：从解出的脚本 JSON 里取 hooks 数组（供 HookEngine 使用）
NSArray *bb_payload_hooks(NSDictionary *payload);

#ifdef __cplusplus
}
#endif
