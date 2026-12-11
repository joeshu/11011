/* pseudo/rex_inchmade_0xbea034.c
 * 2.2.1 里**仅剩的两个硬编码 bundle id** 的处理函数
 * 地址：0x00bea034 .. 0x00bebf2c（7928 字节，1983 条指令）
 *
 * [OBS] 解密串 tv.rexnow.app   → 明文写回 0xf6dede
 * [OBS] 解密串 flux.inchmade.app → 明文写回 0xf6df10
 *       （0xf6dede - 0xf6ded0 = 14 字节，即密文与明文同区紧邻布局）
 * [OBS] 0xbea164  adrp x9, #0xf6d000 ; add x9, x9, #0xed0   → x9  = 0xf6ded0（密文）
 *       0xbea16c  adrp x10,#0xf6d000 ; add x10,x10, #0xede   → x10 = 0xf6dede（明文）
 *       0xbea180  ldrb w12,[x9]
 *       0xbea184  mov  w13,#0x3b
 *       0xbea188  eor  w12,w12,w13        ← 逐字节 XOR 变换
 *       0xbea18c  strb w12,[x10]
 * [OBS] 函数内 2 处 -[NSString isEqualToString:]（selref 0xe84288）：
 *       0xbeac28（x26 = selref）与 0xbeb3a0（x22 = selref）
 *       —— 正好对应这两个 bundle id 的比较
 * [OBS] 本函数不使用任何导入符号（纯整数运算 + 字符串解密 + 内存比较），
 *       所以 objc_msgSend 是通过 __stubs 外的相对调用完成的（0xd62740 等）
 *
 * [DER] 语义：这是"两个特例 App 的判定/参数选择"函数。2.0.7 里同位置有 3 个
 *       明文 CFString（com.lianjunent.arkrpg / com.moonsofa.MoonSofa /
 *       es.produkt.app.panels）；2.2.1 这 3 个已不再出现，只剩下面 2 个。
 */

static const char kRexBundle[]       = "tv.rexnow.app";       /* 0xf6dede */
static const char kInchmadeBundle[]  = "flux.inchmade.app";   /* 0xf6df10 */

/* 解密现场（0xbea164..0xbea18c 摘录，逐字节展开）
 *   for (i = 0; i < N; i++) {
 *       uint8_t c = cipher[0xf6ded0 + i];
 *       plain[0xf6dede + i] = c ^ K_i;      // K_i 每字节不同（本字节示例 0x3b）
 *   }
 */

int select_special_case(NSString *bundleId)
{
    int mode = 0;
    if ([bundleId isEqualToString:@(kRexBundle)]) {          /* 0xbeac28 */
        mode = 1;                                            /* [INF] Rex 分支 */
    } else if ([bundleId isEqualToString:@(kInchmadeBundle)]) { /* 0xbeb3a0 */
        mode = 2;                                            /* [INF] Inchmade 分支 */
    }
    return mode;
}

/* [OBS] 该函数在 0xbea034 附近还引用了两个版本键：
 *       CFBundleShortVersionString / CFBundleVersion
 *       —— 对应 version_not_supported / build_not_supported 闸门。
 */
