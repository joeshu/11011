// Keychain.mm —— Keychain native 层（重建）
//
// 样本证据：
//   SecItemCopyMatching 0x7c4af8  SecItemAdd 0x7c9c18
//   SecItemUpdate 0x7c9828 / 0x7c9da0  SecItemDelete 0x7c4eac
//   属性常量：kSecClassGenericPassword kSecAttrService kSecAttrAccount
//             kSecAttrAccessGroup kSecAttrAccessible* kSecValueData kSecReturnData
//             kSecMatchLimitOne
//   可访问级别串（解密）：when_unlocked_device_only 0xf20e00 /
//                        after_first_unlock_device_only 0xf211c0 /
//                        when_passcode_set_device_only 0xf21200
//   函数名（解密）：apple_keychain_open / get_string / get_bytes / contains /
//                  add_string / add_bytes / update_string / update_bytes /
//                  set_string / set_bytes / remove

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <Security/SecRandom.h>
#include <stdio.h>
#import "include/BBInternal.h"

static NSString *const kBBKeychainServiceDefault = @"BBTweak";

static CFStringRef BBAccessibilityForLevel(BBKeychainAccess access)
{
    switch (access) {
        case BBKeychainAfterFirstUnlockDeviceOnly:
            return kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
        case BBKeychainWhenPasscodeSetDeviceOnly:
            return kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly;
        case BBKeychainWhenUnlockedDeviceOnly:
        default:
            return kSecAttrAccessibleWhenUnlockedThisDeviceOnly;
    }
}

// 句柄：一个很薄的 NSDictionary（service/account/access）
static NSMutableDictionary *BBHandleMake(NSString *service, NSString *account, BBKeychainAccess access)
{
    return [@{
        @"service" : service ?: kBBKeychainServiceDefault,
        @"account" : account ?: @"default",
        @"access"  : @(access),
    } mutableCopy];
}

static NSDictionary *BBQuery(id handle, NSString *key, BOOL returnData)
{
    NSMutableDictionary *q = [@{
        (__bridge id)kSecClass       : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : handle[@"service"],
        (__bridge id)kSecAttrAccount : [NSString stringWithFormat:@"%@.%@",
                                        handle[@"account"], key ?: @""],
        (__bridge id)kSecMatchLimit  : (__bridge id)kSecMatchLimitOne,
    } mutableCopy];
    if (returnData) {
        q[(__bridge id)kSecReturnData] = @YES;      // 0x7c4af8 处的 CopyMatching
    }
    return q;
}

id bb_keychain_open(NSString *service, NSString *account)
{
    return BBHandleMake(service, account, BBKeychainWhenUnlockedDeviceOnly);
}

static NSData *BBKeychainData(id handle, NSString *key)
{
    CFTypeRef out = NULL;
    OSStatus st = SecItemCopyMatching((__bridge CFDictionaryRef)BBQuery(handle, key, YES), &out);
    if (st != errSecSuccess || out == NULL) return nil;
    return CFBridgingRelease(out);
}

id bb_keychain_get_string(id handle, NSString *key)
{
    NSData *d = BBKeychainData(handle, key);
    return d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil;
}

id bb_keychain_get_bytes(id handle, NSString *key)
{
    return BBKeychainData(handle, key);
}

BOOL bb_keychain_contains(id handle, NSString *key)
{
    return BBKeychainData(handle, key) != nil;
}

static BOOL BBKeychainAdd(id handle, NSString *key, NSData *value, BBKeychainAccess access)
{
    NSMutableDictionary *item = [BBQuery(handle, key, NO) mutableCopy];
    [item removeObjectForKey:(__bridge id)kSecMatchLimit];
    item[(__bridge id)kSecValueData]     = value ?: [NSData data];
    item[(__bridge id)kSecAttrAccessible] = (__bridge id)BBAccessibilityForLevel(access);
    OSStatus st = SecItemAdd((__bridge CFDictionaryRef)item, NULL);   // 0x7c9c18
    return st == errSecSuccess;
}

BOOL bb_keychain_add_string(id handle, NSString *key, NSString *value, int access)
{
    return BBKeychainAdd(handle, key, [value dataUsingEncoding:NSUTF8StringEncoding],
                         (BBKeychainAccess)access);
}

BOOL bb_keychain_add_bytes(id handle, NSString *key, NSData *value, int access)
{
    return BBKeychainAdd(handle, key, value, (BBKeychainAccess)access);
}

static BOOL BBKeychainUpdate(id handle, NSString *key, NSData *value)
{
    NSDictionary *attrs = @{ (__bridge id)kSecValueData : value ?: [NSData data] };
    OSStatus st = SecItemUpdate((__bridge CFDictionaryRef)BBQuery(handle, key, NO),
                                (__bridge CFDictionaryRef)attrs);     // 0x7c9828 / 0x7c9da0
    if (st == errSecItemNotFound) {
        return BBKeychainAdd(handle, key, value, BBKeychainWhenUnlockedDeviceOnly);
    }
    return st == errSecSuccess;
}

BOOL bb_keychain_update_string(id handle, NSString *key, NSString *value)
{
    return BBKeychainUpdate(handle, key, [value dataUsingEncoding:NSUTF8StringEncoding]);
}

BOOL bb_keychain_update_bytes(id handle, NSString *key, NSData *value)
{
    return BBKeychainUpdate(handle, key, value);
}

BOOL bb_keychain_set_string(id handle, NSString *key, NSString *value, int access)
{
    if (BBKeychainData(handle, key)) return bb_keychain_update_string(handle, key, value);
    return bb_keychain_add_string(handle, key, value, access);
}

BOOL bb_keychain_set_bytes(id handle, NSString *key, NSData *value, int access)
{
    if (BBKeychainData(handle, key)) return bb_keychain_update_bytes(handle, key, value);
    return bb_keychain_add_bytes(handle, key, value, access);
}

BOOL bb_keychain_remove(id handle, NSString *key)
{
    OSStatus st = SecItemDelete((__bridge CFDictionaryRef)BBQuery(handle, key, NO)); // 0x7c4eac
    return st == errSecSuccess || st == errSecItemNotFound;
}

// SecRandomCopyBytes（样本 2 处调用点，用于 nonce / 盐）
NSData *bb_keychain_random(size_t length)
{
    if (length == 0) return [NSData data];
    NSMutableData *d = [NSMutableData dataWithLength:length];
    if (SecRandomCopyBytes(kSecRandomDefault, length, d.mutableBytes) != errSecSuccess) {
        // 退化为 /dev/urandom（样本里也用到这个路径）
        FILE *f = fopen("/dev/urandom", "rb");
        if (f) {
            fread(d.mutableBytes, 1, length, f);
            fclose(f);
        }
    }
    return d;
}
