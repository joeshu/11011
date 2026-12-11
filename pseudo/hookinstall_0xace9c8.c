/* pseudo/hookinstall_0xace9c8.c
 * hook 安装与状态机
 * 地址：0x00ace9c8 起（函数体 5786 条反汇编行）
 *
 * [OBS] 本函数解出/使用的状态串：
 *       hooks_installed        0xf54a48
 *       hook_not_authorized    0xf54a80
 *       hooks_pending          0xf546c6
 *       hooks_unchanged        0xf7cafb
 *       hooks_empty            0xf7cb17
 *       hook_install_incomplete / hook_restart_required / hook_failed /
 *       hook_bridge_error / hook_bridge_error:  （同一片区）
 * [OBS] 与之配套的运行时能力（导入符号）：
 *       class_addMethod(1) class_replaceMethod(1) method_getImplementation(2)
 *       method_getTypeEncoding(1) objc_getClass(2) object_getClass(2)
 *       object_getClassName(1) ivar_getOffset class_copyMethodList
 * [OBS] 段名字符串 __LINKEDIT / __TEXT / __DATA / __DATA_CONST（inline patch 边界）
 * [OBS] hook 类型前缀 "fish:" / "objc:"（解密串）
 *
 * [DER] 语义
 */

typedef enum {
    HK_EMPTY = 0,          /* hooks_empty          —— 没有需要装的 hook     */
    HK_PENDING,            /* hooks_pending        —— 已解析，待安装       */
    HK_UNCHANGED,          /* hooks_unchanged      —— 与已装的完全一致     */
    HK_INSTALLED,          /* hooks_installed      —— 全部安装成功         */
    HK_INCOMPLETE,         /* hook_install_incomplete —— 部分失败          */
    HK_RESTART_REQUIRED,   /* hook_restart_required —— 需要重启目标进程    */
    HK_NOT_AUTHORIZED,     /* hook_not_authorized  —— 未授权，拒绝安装     */
    HK_FAILED,             /* hook_failed          —— 安装失败             */
    HK_BRIDGE_ERROR,       /* hook_bridge_error    —— 与注入进程通信失败  */
} HookState;

HookState bb_install_hooks(RuleResult *rules, AuthState auth, BOOL *needRestart)
{
    *needRestart = NO;

    /* ① 授权闸门：未 verified 一律 not_authorized，不装任何 hook */
    if (auth != ST_VERIFIED) return HK_NOT_AUTHORIZED;

    /* ② 解出 hook 清单（shield 模块 payload → hook 条目数组） */
    NSArray *hooks = rules->hooks;
    if (hooks.count == 0) return HK_EMPTY;

    /* ③ 与已安装集合比对 */
    if (hooks_equal_installed(hooks)) return HK_UNCHANGED;

    HookState state = HK_PENDING;

    for (NSDictionary *h in hooks) {
        NSString *kind = h[@"kind"];            /* "objc:" / "fish:" */
        if ([kind hasPrefix:@"objc"]) {
            Class cls = objc_getClass(h[@"class"].UTF8String);
            SEL   sel = sel_registerName(h[@"sel"].UTF8String);
            if (!cls) { state = HK_INCOMPLETE; continue; }

            Method m = class_getInstanceMethod(cls, sel);
            IMP orig = m ? method_getImplementation(m) : NULL;
            const char *types = m ? method_getTypeEncoding(m) : "v@:";

            if (orig) {
                class_replaceMethod(cls, sel, h[@"imp"], types);   /* class_replaceMethod */
            } else {
                class_addMethod(cls, sel, h[@"imp"], types);       /* class_addMethod     */
            }
            save_original_imp(cls, sel, orig);                     /* 供 trampoline 调用  */

        } else if ([kind hasPrefix:@"fish"]) {
            /* fishhook 形态：定位 __DATA_CONST,__got 槽，校验原值后改写 */
            uintptr_t *slot = find_got_slot(h[@"image"].UTF8String,
                                            h[@"symbol"].UTF8String);
            if (!slot) { state = HK_BRIDGE_ERROR; continue; }
            if (*slot != (uintptr_t)h[@"orig"].unsignedLongLongValue) {
                state = HK_INCOMPLETE;
                continue;
            }
            vm_protect(mach_task_self(), (vm_address_t)slot, sizeof(*slot), false,
                       VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
            *slot = h[@"new"].unsignedLongLongValue;

        } else {
            /* 未知类型 → hook_bridge_error（与注入端协议不一致） */
            state = HK_BRIDGE_ERROR;
        }
    }

    /* ④ 有 hook 落在已加载但不可改写的镜像 → 需要重启目标进程 */
    if (state == HK_INCOMPLETE && touched_immutable_image()) {
        *needRestart = YES;
        return HK_RESTART_REQUIRED;
    }

    /* ⑤ 结算 */
    if (state == HK_BRIDGE_ERROR) return HK_BRIDGE_ERROR;
    if (state == HK_INCOMPLETE)   return HK_INCOMPLETE;
    return HK_INSTALLED;                                        /* hooks_installed */
}

/* --------------------------------------------------------------
 * [OBS] 本函数还引用 __LINKEDIT / __TEXT / __DATA / __DATA_CONST 段名：
 *       说明 inline hook 前会解析目标 Mach-O 的段边界（与 HookEngine.cpp 一致）。
 * [INF] hook 条目的具体字段（class/sel/imp/types/image/symbol）由 shield payload
 *       定义，dylib 内只有解析器，因此这里是"字段形状"而非真值。
 * -------------------------------------------------------------- */
