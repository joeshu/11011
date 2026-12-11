/* pseudo/apprule_0xbf0c28.c
 * 目标 App 匹配器  —— BBTweak 2.2.1 的核心业务函数
 * 地址：0x00bf0c28 .. 0x00bf20f4（5324 字节，1332 条指令）
 *
 * [OBS] 函数内 5 处 hasSuffix:（selref 0xe84208）：
 *       0xbf0ea8  0xbf1004  0xbf1164  0xbf12cc  0xbf1708
 * [OBS] 键名以 movz/movk 现场拼进栈槽 sp-0x80（mkstr.py 还原）：
 *       payload / ret1 / ret2 / ret3 / ret4
 * [OBS] 33 字节明文常量 "j4c9887df5817eedbefd57d0c98837e77" 在 __cstring 0xde4b94
 *       由 0xbf0cb0..0xbf0cb4 (adrp x1 / add x1,#0xb94) 取址
 * [OBS] 0xbf0d30  ldr w8,[x21,#0x18] ; cmp w8,#8   → shield 值种类 8 = Array
 * [OBS] 0xbf0c50  adrp x8,#0xfb5000 ; add #0x130 ; ldar x9,[x8] → thread-local 模块绑定
 * [OBS] 0xbf0c68  bl 0xd62740 (__stubs → -[NSObject description])
 * [OBS] 0x7a88  ldr w8,[x8,#0xa4c] (0xe86000+0xa4c) → 不透明谓词用的全局
 *
 * [DER] 控制骨架（与 2.0.7 的对应函数一致，2.2.1 多一组 ret4）
 */

// ---- 0xbf0c28 入口：x8 = sret(out), x2 = bundleId(NSString *)
struct RuleResult *select_app(NSString *bundleId /* x2 */)
{
    NSString *bid = [bundleId description];                 // x0 = [x19 description]
    shield::Module *mod = tlv_module();                     // ldar [__thread_bss 键]
    // 0xbf0c88..0xbf0ccc：以 33 字节常量做 key 打开 shield 模块
    shield::Value *root = shield_module_open(mod,
                              "j4c9887df5817eedbefd57d0c98837e77");

    int group = 0;                                          // 0xbf0d0c: mov w8,#7? → 长度字段
    if (array_len(root["payload"]) != 0) {                  // 0xbf0d30 cmp w8,#8
        for (Value *v in root["payload"]) {                 // 每项 0x10 字节
            NSString *s = [NSString stringWithUTF8String:v->cstr];
            if ([bid hasSuffix:s]) { group = 1; break; }    // 0xbf0ea8
        }
    }
    if (group == 0 && array_len(root["ret1"])) {            // 0xbf0f2c
        for (Value *v in root["ret1"]) {
            NSString *s = [NSString stringWithUTF8String:v->cstr];
            if ([bid hasSuffix:s]) { group = 1; break; }    // 0xbf1004
        }
    }
    if (group == 0 && array_len(root["ret2"])) {            // 0xbf1090
        for (Value *v in root["ret2"]) {
            NSString *s = [NSString stringWithUTF8String:v->cstr];
            if ([bid hasSuffix:s]) { group = 2; break; }    // 0xbf1164
        }
    }
    if (group == 0 && array_len(root["ret3"])) {            // 0xbf11f4
        for (Value *v in root["ret3"]) {
            NSString *s = [NSString stringWithUTF8String:v->cstr];
            if ([bid hasSuffix:s]) { group = 3; break; }    // 0xbf12cc
        }
    }
    if (group == 0 && array_len(root["ret4"])) {            // 2.2.1 新增
        for (Value *v in root["ret4"]) {
            NSString *s = [NSString stringWithUTF8String:v->cstr];
            if ([bid hasSuffix:s]) { group = 4; break; }    // 0xbf1708
        }
    }
    return make_result(group, mod);                          // 0xbf1854 收尾
}

/* ---------------------------------------------------------------
 * [OBS] 键名拼装现场（0xbf0d0c..0xbf0d30），mkstr.py 的还原依据：
 *   0xbf0d14  mov  w8, #0x6170
 *   0xbf0d18  movk w8, #0x6c79, lsl #16     → "payl"
 *   0xbf0d1c  stur w8, [x29, #-0x70]
 *   0xbf0d20  mov  w8, #0x6f6c
 *   0xbf0d24  movk w8, #0x6461, lsl #16     → "load"
 *   0xbf0d28  stur w8, [x19, #3]            → 拼成 "payload"
 *   0xbf0d2c  sturb wzr, [x29, #-0x69]      → NUL
 *   … 同一栈槽随后复用为 "ret1"(0xbf0dd0) / "ret2"(0xbf0f34) / "ret3"(0xbf0f98)
 *     / "ret4"(0xbf11f0)
 *
 * [INF] payload 数组里每项的 cstr 是"后缀规则"而不是完整 bundle id —— 由
 *       hasSuffix: 的调用方式（5 处，均与 const char* → NSString 转换相邻）确定。
 * --------------------------------------------------------------- */
