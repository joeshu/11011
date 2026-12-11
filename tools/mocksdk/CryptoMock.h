// CryptoMock.h —— CommonCrypto 接口（仅 -fsyntax-only）
#pragma once
#include "MockIOS.h"

typedef uint32_t CCHmacAlgorithm;
#define kCCHmacAlgSHA1   0
#define kCCHmacAlgSHA256 2
#define kCCHmacAlgSHA512 4

#define CC_SHA256_DIGEST_LENGTH 32
#define CC_SHA1_DIGEST_LENGTH   20

void CCHmac(CCHmacAlgorithm algorithm, const void *key, size_t keyLength,
            const void *data, size_t dataLength, void *macOut);

unsigned char *CC_SHA256(const void *data, uint32_t len, unsigned char *md);
