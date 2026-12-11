// BBInternal.h —— 内部接口（重建）
//
// 约定：所有 `bb_` 前缀函数都是**跨文件契约**，实现分散在 Keychain/Plist/FS/Device/
// Http/AppRules/Activation/HookEngine/ShieldRuntime 里；每个声明后面的地址是
// BBTweak-2.2.1.dylib 里对应 native 函数名/调用点的位置。
#pragma once
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#ifdef __cplusplus
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#endif

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- 运行时 / 生命周期
void bb_runtime_init(void);                 // = __init_offsets[0] 0xb523f8 的等价物
void bb_install_image_watchdog(void);       // _dyld_register_func_for_add_image ×6
void bb_install_ui(void);                   // 长按手势注册（0xc6052c 区）
void bb_native_register_all(void);          // native 表注册（0x1dda4 / 0x74ad90 / 0x7a73f4）
void bb_uninstall_ui(void);

// ---------------------------------------------------------------- Keychain（表 0x7a73f4）
typedef NS_ENUM(int, BBKeychainAccess) {
    BBKeychainWhenUnlockedDeviceOnly = 0,       // when_unlocked_device_only 0xf20e00
    BBKeychainAfterFirstUnlockDeviceOnly,       // after_first_unlock_device_only 0xf211c0
    BBKeychainWhenPasscodeSetDeviceOnly,        // when_passcode_set_device_only 0xf21200
};
id   bb_keychain_open(NSString *service, NSString *account);
id   bb_keychain_get_string(id handle, NSString *key);          // 0x7c4af8
id   bb_keychain_get_bytes(id handle, NSString *key);
BOOL bb_keychain_contains(id handle, NSString *key);
BOOL bb_keychain_add_string(id handle, NSString *key, NSString *value, int access);   // 0x7c9c18
BOOL bb_keychain_add_bytes(id handle, NSString *key, NSData *value, int access);
BOOL bb_keychain_update_string(id handle, NSString *key, NSString *value);            // 0x7c9828
BOOL bb_keychain_update_bytes(id handle, NSString *key, NSData *value);               // 0x7c9da0
BOOL bb_keychain_set_string(id handle, NSString *key, NSString *value, int access);
BOOL bb_keychain_set_bytes(id handle, NSString *key, NSData *value, int access);
BOOL bb_keychain_remove(id handle, NSString *key);                                    // 0x7c4eac
NSData *bb_keychain_random(size_t length);                                            // SecRandomCopyBytes

// ---------------------------------------------------------------- Preferences plist（表 0x74ad90）
id   bb_plist_open(NSString *name, BOOL writable);      // Library/Preferences + .plist
BOOL bb_plist_contains(id handle, NSString *key);
BOOL bb_plist_remove(id handle, NSString *key);
id   bb_plist_get(id handle, NSString *key, int type);  // type: string/bool/bytes
BOOL bb_plist_set(id handle, NSString *key, id value);
BOOL bb_plist_flush(id handle);

// ---------------------------------------------------------------- Filesystem（表 0x74ad90 / 0x7f4eac）
id   bb_fs_home(void);
id   bb_fs_temp(void);
id   bb_fs_list(NSString *path);
BOOL bb_fs_exists(NSString *path);
BOOL bb_fs_is_file(NSString *path);
BOOL bb_fs_is_directory(NSString *path);
id   bb_fs_stat(NSString *path);                        // {type,size}
BOOL bb_fs_mkdir(NSString *path, BOOL recursive);
BOOL bb_fs_create_file(NSString *path, BOOL overwrite);
id   bb_fs_read(NSString *path, long offset, long length);
BOOL bb_fs_write(NSString *path, NSData *data, long offset);
BOOL bb_fs_append(NSString *path, NSData *data);
BOOL bb_fs_copy(NSString *src, NSString *dst, BOOL overwrite);
BOOL bb_fs_move(NSString *src, NSString *dst);
BOOL bb_fs_remove(NSString *path);
id   bb_fs_group(NSString *groupContainerId);

// ---------------------------------------------------------------- Device（表 0x7a73f4）
id       bb_device_info(void);                          // 11 字段，0xf20ce0
double   bb_device_uptime(void);                        // 0xf20d40
long     bb_device_boot_time(void);                     // 0xf20d80（kern.boottime）
double   bb_time_now(void);                             // 0xf20cfb
long long bb_time_now_ms(void);                         // 0xf20d10
id       bb_process_info(void);                         // 0xf172b6
id       bb_process_name(void);
double   bb_uptime(void);

// ---------------------------------------------------------------- HTTP（表 0x1dda4）
id bb_http_request(id config);                          // http_request
id bb_http_send(id config, NSError **error);            // http_send
id bb_http_send_progress(id config, id progress, NSError **error);   // http_send_progress
id bb_http_progress_create(void);                       // http_progress_create
BOOL bb_http_download_resume(NSString *url, NSString *dstPath, id progress, NSError **error);

// ---------------------------------------------------------------- async
id   bb_async_delay(double seconds);
long bb_async_status(id handle);
BOOL bb_async_cancel(id handle);
id   bb_async_result(id handle);
id   bb_async_error(id handle);

// ---------------------------------------------------------------- 目标 App 匹配 / 授权 / hook
id   bb_select_app_rules(NSString *bundleId);           // 0xbf0c28
int  bb_select_special_case(NSString *bundleId);        // 0xbea034
void bb_show_machine_code_alert(void);                  // 0xc39584 + 0xc3f8e0

// 机器码 / 激活（Activation.mm）
NSString *bb_machine_code(void);
NSString *bb_machine_code_display(void);
NSDictionary *bb_verify_with_backend(NSString *code, NSString **outToken);
NSDictionary *bb_fetch_discovery(NSString *code);        // discovery_http_
int  bb_activation_entry(NSString *code);               // 返回 BBAuthState
void bb_activation_keepalive(NSTimeInterval interval);
BOOL bb_verify_token(NSString *token, NSString *code, NSString *bundleId,
                     NSDictionary **outPayload);

// ---------------------------------------------------------------- hook 引擎（HookEngine.mm）
// 必须与定义保持同一语言链接（定义处是 extern "C"），否则链接期符号对不上。
IMP  bb_hook_objc(void *cls, SEL sel, IMP replacement, const char *types);
BOOL bb_hook_got(const char *image, const char *symbol,
                 uintptr_t replacement, uintptr_t *originalOut);
BOOL bb_hook_inline(uintptr_t target, const uint8_t *patch, size_t len);
void bb_unhook_all(void);
void bb_hook_install_all(id rules);

#ifdef __cplusplus
}
#endif
