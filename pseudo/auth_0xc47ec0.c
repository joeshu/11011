/* pseudo/auth_0xc47ec0.c
 * 授权校验 + hook 配置下发
 * 地址：0x00c47ec0 ..（函数体 4175 条反汇编行，属于"巨型解密 + 分支"函数）
 *
 * [OBS] 本函数解出并使用的业务串（analysis_dec_all4.txt 中 tag=0xc47ec0 的记录）：
 *       verified                0xf7cf6b
 *       not_authorized          0xf7cf8f
 *       discovery_http_         0xf7d220
 *       verify_http_            0xf7d23d
 *       token_saved             （keychain 键）
 *       sandboxReceipt          （收据校验）
 * [OBS] 函数内出现 409 处 ldrb/strb 配对（finddec.py 统计），即大量逐字节解密块，
 *       说明它同时负责把 hook 配置/状态串解出来。
 * [OBS] 同步用到的 native 边界：apple_device_info / apple_keychain_* / http_send
 *       （xref：0x7a73f4、0x1dda4 两张 native 表）
 *
 * [DER] 流程（顺序由 trace 锚点 + 状态串出现次序确定）
 */

typedef enum {
    ST_NOT_STARTED = 0,
    ST_VERIFIED,
    ST_NOT_AUTHORIZED,
    ST_AUTHORIZATION_FAILED,
    ST_VERSION_NOT_SUPPORTED,
    ST_BUILD_NOT_SUPPORTED,
    ST_BBVERSION_TOO_OLD,
    ST_STARTUP_ERROR,
} AuthState;

AuthState bb_authorize(Module *mod, NSString *machineCode)
{
    /* ① 模块校验：shield::validate(Module const&) → CompatibilityError / LanguageFailure */
    try {
        if (!shield_validate(mod))
            return ST_NOT_AUTHORIZED;                  /* not_authorized */
    } catch (CompatibilityError &e) {
        return ST_VERSION_NOT_SUPPORTED;               /* version_not_supported */
    }

    /* ② 版本闸门：CFBundleShortVersionString / CFBundleVersion
     *    （引用点见 0xbea034；bbversion_too_old 是本程序自己的版本闸门） */
    if (!version_ok(mod)) return ST_BBVERSION_TOO_OLD;
    if (!build_ok(mod))   return ST_BUILD_NOT_SUPPORTED;

    /* ③ 设备指纹 → 机器码（11 字段，见 Device.mm） */
    NSDictionary *info = apple_device_info();
    NSString *code = shield_compute_machine_code(info);   /* [INF] 算法在 shield 脚本内 */

    /* ④ 本地 token：keychain 里 token_saved 与机器码比对 */
    NSString *saved = apple_keychain_get_string(keychain_open("BBTweak", "token"), "token_saved");
    if (saved && [saved isEqualToString:code]) {
        /* ⑤ 仍要走一次 discovery_http_ 拉最新 hook 配置 */
        id cfg = http_send(@{ @"url" : @"discovery_http_" /* + host/path */,
                              @"method" : @"POST",
                              @"verify_tls" : @YES,
                              @"retry_max_attempts" : @3 });
        if (cfg) {
            load_payload_blocks(cfg);                  /* payload / dataDict / block0..block4 */
            return ST_VERIFIED;                        /* verified */
        }
        return ST_AUTHORIZATION_FAILED;                /* authorization_failed */
    }

    /* ⑥ 没 token 或 token 不匹配：走在线校验 verify_http_（上报指纹 + 机器码换 token） */
    id resp = http_send(@{ @"url" : @"verify_http_" /* + host/path */,
                           @"method" : @"POST",
                           @"body" : code,
                           @"timeout_ms" : @30000 });
    if (resp && issued_token(resp)) {
        apple_keychain_set_string(keychain_open("BBTweak", "token"),
                                  "token_saved", code,
                                  ACCESS_WHEN_UNLOCKED_DEVICE_ONLY);
        return ST_VERIFIED;
    }

    /* ⑦ 兜底：App Store 收据（StoreKit Transaction / VerificationResult） */
    if (sandboxReceipt_valid()) return ST_VERIFIED;

    return ST_NOT_AUTHORIZED;
}

/* --------------------------------------------------------------
 * [OBS] 数据面键（解密串，来自 payload/blocks 区）：
 *       payload / dataDict / block0 block1 block2 block3 block4 / sandboxReceipt
 *       分块内容用 zlib inflate + shield::crypto::LocalCipher 解开
 * [INF] block0..4 与 0xe7ab90 起的 32hex 常量表一一对应（2.0.7 的观察沿用）
 * -------------------------------------------------------------- */
