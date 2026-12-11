/* pseudo/natives_0x7a73f4.c
 * native 函数表：keychain / device / plist / fs / http / async
 *
 * [OBS] 三张表的宿主函数（usage_map.txt 里"引用这些字符串的函数"）：
 *       0x007a73f4 → apple_keychain_* / apple_device_info / when_*_device_only
 *       0x0074ad90 → apple_plist_* / apple_fs_* / "filesystem failure"
 *       0x001dda4  → http_* / async_*
 * [OBS] 另一种实现（0x7f4eac）也引用 apple_fs_*（第二份/兼容路径）
 * [OBS] 表项字符串地址（解密后 VA）：
 *       http_send 0xe8511e        http_send_progress 0xe85150
 *       http_progress 0xe85171    http_progress_create 0xf0cca0
 *       async_cancel 0xe851be     async_error 0xe851d7
 *       async_status 0xf0cd4e     async_result 0xf0cd82
 *       apple_keychain_get_string 0xf20a60 … apple_keychain_remove 0xf20ca0
 *       apple_keychain_open 0xf20dc0
 *       apple_device_info 0xf20ce0  time_now 0xf20cfb  time_now_ms 0xf20d10
 *       apple_device_uptime 0xf20d40  apple_device_boot_time 0xf20d80
 *       apple_plist_open 0xf17310 … apple_plist_set_ 0xf17460
 *       apple_fs_group 0xf1729f  process 0xf172b6  apple_fs_copy 0xf285ed …
 * [DER] 注册形态：名字 + 参数个数 + C++ 回调 → 插入 shield::Map，
 *       as_vm 里以 Map 成员查找调用（`map::at:  key not found` 是查表失败的报错串）。
 */

/* 表项形状（[DER]，与 as_vm 的 native 调用约定一致） */
typedef struct {
    const char *name;                       /* 0xe8511e 等地址上的 ASCII 名 */
    int         argc;
    ShieldValue (*fn)(const ShieldValue *args, int argc, void *ctx);
} NativeEntry;

/* ---- 表 0x1dda4（http / async） */
static const NativeEntry kHttpAsyncTable[] = {
    { "http_request",         1, n_http_request },
    { "http_send",            2, n_http_send },
    { "http_send_progress",   3, n_http_send_progress },
    { "http_progress_create", 0, n_http_progress_create },
    { "~http_progress",       1, n_http_progress_dtor },
    { "async_delay",          1, n_async_delay },
    { "async_status",         1, n_async_status },
    { "async_cancel",         1, n_async_cancel },
    { "async_result",         1, n_async_result },
    { "async_error",          1, n_async_error },
};

/* ---- 表 0x7a73f4（keychain / device） */
static const NativeEntry kKeychainDeviceTable[] = {
    { "apple_keychain_open",          2, n_kc_open },
    { "apple_keychain_get_string",    2, n_kc_get_string },
    { "apple_keychain_get_bytes",     2, n_kc_get_bytes },
    { "apple_keychain_contains",      2, n_kc_contains },
    { "apple_keychain_add_string",    4, n_kc_add_string },
    { "apple_keychain_add_bytes",     4, n_kc_add_bytes },
    { "apple_keychain_update_string", 3, n_kc_update_string },
    { "apple_keychain_update_bytes",  3, n_kc_update_bytes },
    { "apple_keychain_set_string",    4, n_kc_set_string },
    { "apple_keychain_set_bytes",     4, n_kc_set_bytes },
    { "apple_keychain_remove",        2, n_kc_remove },
    { "apple_device_info",            0, n_device_info },
    { "apple_device_uptime",          0, n_device_uptime },
    { "apple_device_boot_time",       0, n_device_boot_time },
    { "time_now",                     0, n_time_now },
    { "time_now_ms",                  0, n_time_now_ms },
    { "process",                      0, n_process },
    { "processName",                  0, n_process_name },
    { "uptime",                       0, n_uptime },
};

/* ---- 表 0x74ad90（plist / fs） */
static const NativeEntry kPlistFsTable[] = {
    { "apple_plist_open",     2, n_plist_open },
    { "apple_plist_contains", 2, n_plist_contains },
    { "apple_plist_remove",   2, n_plist_remove },
    { "apple_plist_get_",     3, n_plist_get },       /* get_*：按后缀区分类型 */
    { "apple_plist_set_",     3, n_plist_set },
    { "apple_fs_list",        1, n_fs_list },
    { "apple_fs_mkdir",       2, n_fs_mkdir },
    { "apple_fs_create_file", 2, n_fs_create_file },
    { "apple_fs_read",        3, n_fs_read },
    { "apple_fs_write",       3, n_fs_write },
    { "apple_fs_append",      2, n_fs_append },
    { "apple_fs_copy",        3, n_fs_copy },
    { "apple_fs_move",        2, n_fs_move },
    { "apple_fs_remove",      1, n_fs_remove },
    { "apple_fs_home",        0, n_fs_home },
    { "apple_fs_temp",        0, n_fs_temp },
    { "apple_fs_exists",      1, n_fs_exists },
    { "apple_fs_is_file",     1, n_fs_is_file },
    { "apple_fs_is_directory",1, n_fs_is_directory },
    { "apple_fs_stat",        1, n_fs_stat },
    { "apple_fs_group",       1, n_fs_group },
};

/* [OBS] 参数个数按解密串上下文与调用点推得：[DER]
 *       apple_keychain_set_string 4 = (handle, key, value, access)
 *       apple_plist_get_ 3 = (handle, key, type)   type ∈ string/bool/bytes
 *       apple_fs_read 3 = (path, offset, length)
 * [INF] 返回值为 shield 值（Int / String / Bytes / Optional），失败时抛
 *       LanguageFailure（"filesystem failure" / "record schema mismatch"）。
 */
