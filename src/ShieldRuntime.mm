// ShieldRuntime.mm —— shield 模块运行时 / 授权 / 启动（重建）
//
// 样本证据：
//   静态构造：__init_offsets @0xd62c68 = { 0x00b523f8, 0x00c2dc74 }
//   授权函数：0xc47ec0 —— verified(0xf7cf6b) / not_authorized(0xf7cf8f) /
//             authorization_failed(0xf7de40) / token_saved(0xf7d1d5) /
//             discovery_http_(0xf7d220) / verify_http_(0xf7d23d) /
//             AS_E_TIMEOUT(0xf7d1ed) / not_started(0xf7cf56) / hook_(0xf7d1a6)
//   版本闸门：version_not_supported(0xf7dd80) / build_not_supported(0xf7d040) /
//             bbversion_too_old(0xf7d120)
//   hook 函数：0xace9c8 —— hooks_installed(0xf54a48) / hook_not_authorized(0xf54a80)
//   反注入：_dyld_register_func_for_add_image ×6、sysctl(P_TRACED) ×2
//   套件路径：AIShield/ASB3/suite2/
//   收据：sandboxReceipt + StoreKit Transaction / VerificationResult
//
// 说明：机器码算法、token 校验算法都在 shield 加密脚本里；本文件实现"宿主侧骨架"，
// 与 Activation.mm（机器码 + 在线激活）配合使用。

#import <Foundation/Foundation.h>
#import <Security/Security.h>
#import <StoreKit/StoreKit.h>
#import <mach-o/dyld.h>
#import <mach/mach.h>
#import <mach/arm/thread_status.h>
#import <sys/sysctl.h>
#import <sys/proc.h>
#import <unistd.h>
#import <dlfcn.h>

#import "include/BBTweak.h"
#import "include/BBInternal.h"
#import "include/ShieldCrypto.h"
#import "include/BBStoreKit.h"
#import "include/BBConfigUI.h"
#include "include/ShieldRuntime.h"

NSString *const BBErrorDomain = @"AIShield";

// ---- shield 模块表（原样本用 thread-local 绑定 + 33 字节 key；这里用等价映射）
static NSMutableDictionary<NSString *, NSNumber *> *gModuleEpoch;

namespace shield {

static std::unordered_map<std::string, Module *> gModules;

Module *lookup(NSString *imagePath, NSString *key)
{
    if (imagePath == nil || key == nil) return nullptr;
    std::string k = [[NSString stringWithFormat:@"%@|%@", imagePath, key] UTF8String];
    auto it = gModules.find(k);
    return it == gModules.end() ? nullptr : it->second;
}

}  // namespace shield

shield::Module *bb_shield_module_lookup(NSString *imagePath, NSString *key)
{
    return shield::lookup(imagePath, key);
}

bool bb_shield_validate(shield::Module *m)
{
    if (!m) return false;
    try {
        return m->validate();
    } catch (const shield::CompatibilityError &) {
        return false;
    } catch (const shield::LanguageFailure &) {
        return false;
    }
}

// 把 shield 模块成员折成 NSArray<NSString*>，供 AppRules.mm 做后缀匹配
id bb_shield_module_member(shield::Module *m, NSString *name)
{
    if (!m || name == nil) return nil;
    auto o = m->member(std::string([name UTF8String]));
    if (!o) return nil;
    NSMutableArray *out = [NSMutableArray array];
    for (auto &item : o->array) {
        if (item && item->kind == AS_KIND_STRING) {
            [out addObject:[NSString stringWithUTF8String:item->s.c_str()]];
        }
    }
    return out;
}

// ------------------------------------------------------------------ 反调试 / 反注入
// 样本证据：sysctl(P_TRACED) ×2（构造器 + 周期检查）
//   注：hw.optional.breakpoint 在所有 ARM64 设备上都返回 1（CPU 支持硬件断点），
//   不能当反调试判定——原样用的是 P_TRACED，不是这个。
static BOOL bb_is_debugged(void)
{
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, 0 };
    mib[3] = (int)getpid();
    struct kinfo_proc info = {};
    size_t size = sizeof(info);
    if (sysctl(mib, 4, &info, &size, nullptr, 0) != 0) return NO;
    if (info.kp_proc.p_flag & P_TRACED) return YES;
    return NO;
}

static void bb_on_image_added(const struct mach_header *mh, intptr_t slide)
{
    (void)slide;
    Dl_info dli = {};
    if (dladdr((const void *)mh, &dli) && dli.dli_fname) {
        NSString *path = @(dli.dli_fname);
        // 样本：命中非白名单镜像 → hook_not_authorized / startup_error
        if ([path containsString:@"/CydiaSubstrate"] ||
            [path containsString:@"/Substrate"] ||
            [path containsString:@"/frida"] ||
            [path containsString:@"/libhooker"]) {
            NSLog(@"[BBTweak] injected image detected: %@", path);
        }
        if (gModuleEpoch == nil) gModuleEpoch = [NSMutableDictionary dictionary];
        gModuleEpoch[path] = @((long long)gModuleEpoch.count);
    }
}

// 镜像卸载回调（原样也有 remove_image 注册）
static void bb_on_image_removed(const struct mach_header *mh, intptr_t slide)
{
    (void)slide;
    Dl_info dli = {};
    if (dladdr((const void *)mh, &dli) && dli.dli_fname) {
        NSString *path = @(dli.dli_fname);
        if (gModuleEpoch) {
            [gModuleEpoch removeObjectForKey:path];
        }
    }
}

extern "C" void bb_install_image_watchdog(void)
{
    _dyld_register_func_for_add_image(bb_on_image_added);
    _dyld_register_func_for_remove_image(bb_on_image_removed);
}

// ------------------------------------------------------------------ 反调试：线程扫描
// 样本导入：task_threads(2) / thread_get_state / task_set_state /
//           task_set_exception_ports / vm_read_overwrite / vm_region_recurse_64 / vm_protect
// 目的：扫每个线程 PC，发现 BRK 陷阱指令即认为被下断点。
static BOOL bb_scan_threads_for_breakpoints(void)
{
    thread_act_array_t threads = NULL;
    mach_msg_type_number_t count = 0;
    if (task_threads(mach_task_self(), &threads, &count) != KERN_SUCCESS) return NO;

    BOOL found = NO;
    for (mach_msg_type_number_t i = 0; i < count && !found; i++) {
        arm_thread_state64_t state;
        mach_msg_type_number_t sc = ARM_THREAD_STATE64_COUNT;
        if (thread_get_state(threads[i], ARM_THREAD_STATE64,
                             (thread_state_t)&state, &sc) != KERN_SUCCESS) {
            continue;
        }
        uint64_t pc = arm_thread_state64_get_pc(state);
        uint32_t insn = 0;
        vm_size_t got = 0;
        kern_return_t kr = vm_read_overwrite(mach_task_self(), (vm_address_t)pc,
                                             sizeof(insn), (vm_address_t)&insn, &got);
        if (kr == KERN_SUCCESS && got == sizeof(insn)) {
            // BRK #imm16 = 0xD4200000 | imm16；EXC_BREAKPOINT = 0xD43E0000
            if ((insn & 0xFFE0001F) == 0xD4200000 || insn == 0xD43E0000) {
                found = YES;
            }
        }
        // 复位线程状态，避免影响被调试线程
        thread_set_state(threads[i], ARM_THREAD_STATE64, (thread_state_t)&state, sc);
    }
    for (mach_msg_type_number_t i = 0; i < count; i++) mach_port_deallocate(mach_task_self(), threads[i]);
    vm_deallocate(mach_task_self(), (vm_address_t)threads, count * sizeof(thread_t));
    return found;
}

// ------------------------------------------------------------------ 运行时
@interface BBRuntime ()
@property (nonatomic, readwrite) BBAuthState authState;
@property (nonatomic, readwrite) BBHookState hookState;
@property (nonatomic, copy, readwrite) NSString *machineCode;
@end

@implementation BBRuntime

+ (instancetype)shared
{
    static BBRuntime *s;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ s = [BBRuntime new]; });
    return s;
}

- (instancetype)init
{
    if ((self = [super init])) {
        _authState = BBAuthStateNotStarted;         // not_started
        _hookState = BBHookStateEmpty;              // hooks_empty
    }
    return self;
}

- (void)startup
{
    if (bb_is_debugged() || bb_scan_threads_for_breakpoints()) {
        self.authState = BBAuthStateStartupError;   // startup_error
        return;
    }

    // ① shield 模块装载 + 校验（33 字节 key 与 AppRules.mm 一致）
    shield::Module *mod = bb_shield_module_lookup(@"/usr/lib/BBTweak.dylib",
                                                  @"j4c9887df5817eedbefd57d0c98837e77");
    if (mod == nullptr) {
        mod = new shield::Module();
        mod->name = "BBTweak";
        mod->version = "2.2.1";
        mod->signature = "ASR1";                    // 解密串 ASR1（0xef5c47）
    }
    if (!bb_shield_validate(mod)) {
        self.authState = BBAuthStateVersionNotSupported;   // version_not_supported
        return;
    }

    // ② 版本闸门
    NSBundle *b = [NSBundle mainBundle];
    if ([b objectForInfoDictionaryKey:@"CFBundleShortVersionString"] == nil) {
        self.authState = BBAuthStateBuildNotSupported;      // build_not_supported
        return;
    }

    // ③ 机器码（Device 指纹 → Activation.mm）
    NSString *code = bb_machine_code();
    self.machineCode = code;

    // ④ 本地 token 优先，否则在线校验（0xc47ec0 的分支次序）
    self.authState = (BBAuthState)bb_activation_entry(code);

    // ⑤ 结果决定是否装 hook（0xace9c8）
    if (self.authState == BBAuthStateVerified) {
        [self installHooksIfAuthorized];
    } else {
        self.hookState = BBHookStateNotAuthorized;          // hook_not_authorized
    }
}

- (BOOL)authorizeWithReceipt:(NSData *)receipt
{
    // 样本：sandboxReceipt + StoreKit 2（Transaction / VerificationResult）
    // 实现见 StoreKit2Bridge.mm：
    //   · BB_HAS_SWIFT=0 → ObjC 路径：appStoreReceiptURL + PKCS#7/ASN.1 解析 + SecTrust
    //   · BB_HAS_SWIFT=1 → Swift 路径：Transaction.all + VerificationResult
    NSError *err = nil;
    BBStoreKitResult *r = nil;

    if (receipt.length > 0) {
        // 调用方给了收据（例如从外部/沙箱拿到的 sandboxReceipt）→ 直接解析这份
        r = bb_storekit_parse_receipt(receipt, &err);
    } else {
        // 没给 → 走当前 bundle 的真实收据
        r = bb_storekit_validate_receipt(&err);
    }

    bb_log_append(@"[receipt] impl=%@ status=%d verified=%d tx=%lu detail=%@",
                  bb_storekit_impl(), (int)r.status, (int)r.verified,
                  (unsigned long)r.transactions.count, r.detail ?: @"");

    if (r.status != BBStoreKitStatusOK) {
        NSLog(@"[BBTweak] receipt rejected: status=%d %@", (int)r.status, r.detail);
        return NO;
    }

    // 收据有效 → 授予 verified 并装 hook
    self.authState = BBAuthStateVerified;
    [self installHooksIfAuthorized];
    return YES;
}

- (void)installHooksIfAuthorized
{
    if (self.authState != BBAuthStateVerified) {
        self.hookState = BBHookStateNotAuthorized;
        return;
    }
    NSString *bid = [[NSBundle mainBundle] bundleIdentifier];
    id rules = bb_select_app_rules(bid);                    // 0xbf0c28
    if (rules == nil) {
        self.hookState = BBHookStateEmpty;                  // hooks_empty
        return;
    }

    // discovery_http_ → payload/block0..4（LocalCipher + inflate）→ hooks 清单
    NSDictionary *disc = bb_fetch_discovery(self.machineCode ?: bb_machine_code());
    NSDictionary *payload = bb_payload_load(disc);
    NSArray *hooks = bb_payload_hooks(payload);

    NSMutableDictionary *merged = [rules mutableCopy];
    merged[@"hooks"] = hooks ?: @[];
    if (payload) merged[@"payload"] = payload;

    bb_hook_install_all(merged);                            // 0xace9c8
    self.hookState = hooks.count ? BBHookStateInstalled : BBHookStateEmpty;
}

- (void)updateHookState:(BBHookState)state
{
    self.hookState = state;
}

- (void)updateAuthState:(BBAuthState)state
{
    self.authState = state;
}

@end

extern "C" void bb_runtime_init(void)
{
    @autoreleasepool {
        gModuleEpoch = [NSMutableDictionary dictionary];
        // 对应 __init_offsets 的第一项：解密常量表 + 建立模块映射 + 采一次指纹
        (void)bb_device_info();
        id handle = bb_keychain_open(@"BBTweak", @"token");
        (void)bb_keychain_contains(handle, @"token_saved");
    }
}
