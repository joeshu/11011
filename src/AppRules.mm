// AppRules.mm —— 目标 App 匹配器（0xbf0c28 的等价实现）
//
// 静态证据：
//   * 函数 0xbf0c28，5324 字节，5 处 hasSuffix:（0xbf0ea8/0xbf1004/0xbf1164/0xbf12cc/0xbf1708）
//   * 键名不是密文，而是 movz/movk 现场拼进栈槽：payload / ret1 / ret2 / ret3 / ret4
//     （mkstr.py 还原：0xbf0c28 sp-0x80）
//   * 模块查找 key 是 33 字节明文常量 "j4c9887df5817eedbefd57d0c98837e77"（__cstring 0xde4b94）
//   * 0xbf0d30: ldr w8,[x21,#0x18]; cmp w8,#8 → shield 值种类 8 = Array
//   * 0xbf0c50: ldar x9,[0xfb5130] → thread-local 模块绑定
//   * 特例两个 App 在 0xbea034（密文 0xf6ded0 → 明文 tv.rexnow.app / flux.inchmade.app）
//
// 因此本文件就是"匹配器"：不包含任何 App 名单（除上面两个硬编码特例）。

#import <Foundation/Foundation.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"
#include "include/ASValue.h"
#include "include/ShieldRuntime.h"

// 与 dylib 里 movz/movk 组成的 5 个键一一对应
static NSString *const kKeyPayload = @"payload";
static NSString *const kKeyRet1    = @"ret1";
static NSString *const kKeyRet2    = @"ret2";
static NSString *const kKeyRet3    = @"ret3";
static NSString *const kKeyRet4    = @"ret4";      // ← 2.2.1 新增

typedef NS_ENUM(int, BBAppRuleGroup) {
    BBAppRuleGroupNone    = 0,
    BBAppRuleGroupPayload = 1,
    BBAppRuleGroupRet1    = 1,
    BBAppRuleGroupRet2    = 2,
    BBAppRuleGroupRet3    = 3,
    BBAppRuleGroupRet4    = 4,
};

// 对应 0xbf0d30 的 `ldr w8,[x21,#0x18]; cmp w8,#8`
static BOOL BBModuleMemberIsArray(shield::Module *mod, NSString *name)
{
    if (!mod || name == nil) return NO;
    auto o = mod->member(std::string([name UTF8String]));
    return o && o->kind == AS_KIND_ARRAY;
}

// payload 数组里每一项是 C 字符串（[NSString stringWithUTF8String: v->cstr]）
static BOOL BBMatchesAnySuffix(NSString *bundleId, NSArray *suffixes)
{
    if (![suffixes isKindOfClass:[NSArray class]]) return NO;
    for (id item in suffixes) {
        if (![item isKindOfClass:[NSString class]]) continue;
        if ([bundleId hasSuffix:item]) {          // 0xbf0ea8 等 5 处
            return YES;
        }
    }
    return NO;
}

id bb_select_app_rules(NSString *bundleId)
{
    if (bundleId.length == 0) return nil;

    // 0xbf0c68 … 0xbf0c84：先 [bundleId description] 归一化，再取 bundle / 可执行路径
    NSString *bid = [bundleId description];

    // 0xbf0c50：ldar x9,[0xfb5130] → thread-local 模块绑定；
    // 0xbf0ccc：用 33 字节 key 打开模块
    shield::Module *mod = bb_shield_module_lookup(@"/usr/lib/BBTweak.dylib",
                                                  @"j4c9887df5817eedbefd57d0c98837e77");
    if (mod == nullptr) return nil;

    // ---- 2.2.1 里仅存的两个硬编码特例（0xbea034）
    int special = bb_select_special_case(bid);

    BBAppRuleGroup group = BBAppRuleGroupNone;

    // ---- payload（0xbf0d30 起：先判 Array，再逐项 hasSuffix）
    if (BBModuleMemberIsArray(mod, kKeyPayload)) {
        if (BBMatchesAnySuffix(bid, bb_shield_module_member(mod, kKeyPayload))) {
            group = BBAppRuleGroupPayload;
        }
    }

    // ---- ret1 / ret2 / ret3 / ret4（2.2.1 比 2.0.7 多一组 ret4）
    if (group == BBAppRuleGroupNone && BBModuleMemberIsArray(mod, kKeyRet1)) {
        if (BBMatchesAnySuffix(bid, bb_shield_module_member(mod, kKeyRet1))) {
            group = BBAppRuleGroupRet1;
        }
    }
    if (group == BBAppRuleGroupNone && BBModuleMemberIsArray(mod, kKeyRet2)) {
        if (BBMatchesAnySuffix(bid, bb_shield_module_member(mod, kKeyRet2))) {
            group = BBAppRuleGroupRet2;
        }
    }
    if (group == BBAppRuleGroupNone && BBModuleMemberIsArray(mod, kKeyRet3)) {
        if (BBMatchesAnySuffix(bid, bb_shield_module_member(mod, kKeyRet3))) {
            group = BBAppRuleGroupRet3;
        }
    }
    if (group == BBAppRuleGroupNone && BBModuleMemberIsArray(mod, kKeyRet4)) {
        if (BBMatchesAnySuffix(bid, bb_shield_module_member(mod, kKeyRet4))) {
            group = BBAppRuleGroupRet4;
        }
    }

    if (group == BBAppRuleGroupNone && special == 0) return nil;

    // 命中后返回 shield 结果对象（2.0.7 里由 sub_a2d89c 封装的同一结构）
    return @{
        @"group"      : @(group),
        @"special"    : @(special),
        @"bundle"     : bid,
        @"module_key" : @"j4c9887df5817eedbefd57d0c98837e77",
        @"hooks"      : @[],       // 真实 hook 清单由 payload/block0..4 下发，见 hookinstall 伪码
    };
}

// ---------------------------------------------------------------------------
// 0xbea034 的等价实现：仅存的两个硬编码 bundle id
//   [OBS] 0xbea164 adrp x9,#0xf6d000; add #0xed0 → 0xf6ded0（密文）
//         0xbea16c adrp x10,#0xf6d000; add #0xede → 0xf6dede（明文 "tv.rexnow.app"）
//         0xbea180 ldrb/eor #0x3b/strb —— 逐字节变换后写回
//         0xf6df10 = "flux.inchmade.app"
//   两处 -[NSString isEqualToString:]（selref 0xe84288）在 0xbeac28 / 0xbeb3a0
// ---------------------------------------------------------------------------
int bb_select_special_case(NSString *bundleId)
{
    static NSString *const kRex      = @"tv.rexnow.app";      // 0xf6dede
    static NSString *const kInchmade = @"flux.inchmade.app";  // 0xf6df10

    if ([bundleId isEqualToString:kRex])      return 1;       // 0xbeac28
    if ([bundleId isEqualToString:kInchmade]) return 2;       // 0xbeb3a0
    return 0;
}
