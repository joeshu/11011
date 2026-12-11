// SecurityMock.h —— Security.framework 接口（仅 -fsyntax-only）
#pragma once
#include "MockIOS.h"

typedef int32_t OSStatus_t;
typedef const void *CFTypeRefLocal;

#define noErr 0
#define errSecSuccess 0
#define errSecItemNotFound (-25300)
#define errSecDuplicateItem (-25299)
#define errSecInteractionNotAllowed (-25308)

extern const struct __CFString *kSecClass;
extern const struct __CFString *kSecClassGenericPassword;
extern const struct __CFString *kSecAttrService;
extern const struct __CFString *kSecAttrAccount;
extern const struct __CFString *kSecAttrGeneric;
extern const struct __CFString *kSecValueData;
extern const struct __CFString *kSecReturnData;
extern const struct __CFString *kSecReturnAttributes;
extern const struct __CFString *kSecMatchLimit;
extern const struct __CFString *kSecMatchLimitOne;
extern const struct __CFString *kSecMatchLimitAll;
extern const struct __CFString *kSecAttrAccessible;
extern const struct __CFString *kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
extern const struct __CFString *kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
extern const struct __CFString *kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
extern const struct __CFString *kSecAttrAccessGroup;
extern const struct __CFString *kSecAttrAccessibleAlways;

OSStatus SecItemAdd(CFDictionaryRef attributes, CFTypeRef *result);
OSStatus SecItemUpdate(CFDictionaryRef query, CFDictionaryRef attributesToUpdate);
OSStatus SecItemCopyMatching(CFDictionaryRef query, CFTypeRef *result);
OSStatus SecItemDelete(CFDictionaryRef query);

// SecRandom
extern const struct __CFString *kSecRandomDefault;
int SecRandomCopyBytes(const void *rnd, size_t count, void *bytes);
