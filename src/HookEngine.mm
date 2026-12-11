// HookEngine.mm —— hook 引擎（重建）
//
// 样本证据：
//   导入：class_addMethod(1) class_replaceMethod(1) method_getImplementation(2)
//         method_getTypeEncoding(1) objc_getClass(2) object_getClass(2)
//         object_getClassName(1) ivar_getOffset class_copyMethodList
//   段名字符串（解密）：__LINKEDIT / __TEXT / __DATA / __DATA_CONST
//   类型串：fish: / objc:
//   状态串：hooks_installed / hooks_pending / hook_failed / hook_bridge_error /
//           hook_install_incomplete / hook_restart_required
//
// 两种形态：
//   ① objc：class_replaceMethod / class_addMethod，保存原 IMP 供 trampoline 调回；
//   ② fish：解析目标镜像 Mach-O，改 __DATA_CONST,__got / __got 的绑定槽（真 fishhook）。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <mach/mach.h>
#import <libkern/OSCacheControl.h>
#import <dlfcn.h>
#import <string.h>
#include <string>
#include <vector>
#include <mutex>

#import "include/BBInternal.h"

namespace {

struct ObjcHook {
    __unsafe_unretained Class cls;
    SEL   sel;
    IMP   original;
    IMP   replacement;
    std::string types;
};

struct GotHook {
    uintptr_t *slot;
    uintptr_t  original;
    uintptr_t  replacement;
};

struct InlineHook {
    uintptr_t address;
    uint8_t   saved[16];
    size_t    length;
};

std::mutex gLock;                       // 用 ObjC 互斥锁保证与 ObjC 侧一致（见下）
std::vector<ObjcHook> gObjcHooks;
std::vector<GotHook>  gGotHooks;
std::vector<InlineHook> gInlineHooks;

struct SegmentRange { uintptr_t start = 0, end = 0; bool ok = false; };

SegmentRange find_segment(const mach_header_64 *mh, const char *segname, intptr_t slide)
{
    SegmentRange r;
    if (!mh) return r;
    const uint8_t *p = (const uint8_t *)mh + sizeof(mach_header_64);
    for (uint32_t i = 0; i < mh->ncmds; i++) {
        const load_command *lc = (const load_command *)p;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(segment_command_64)) {
            const segment_command_64 *sg = (const segment_command_64 *)lc;
            if (strncmp(sg->segname, segname, 16) == 0) {
                r.start = (uintptr_t)(sg->vmaddr + slide);
                r.end   = r.start + sg->vmsize;
                r.ok    = true;
                return r;
            }
        }
        p += lc->cmdsize;
    }
    return r;
}

const mach_header_64 *image_header_for(const char *name, intptr_t *outSlide)
{
    for (uint32_t i = 0; i < _dyld_image_count(); i++) {
        const char *n = _dyld_get_image_name(i);
        if (!n) continue;
        if (strstr(n, name)) {
            if (outSlide) *outSlide = _dyld_get_image_vmaddr_slide(i);
            return (const mach_header_64 *)_dyld_get_image_header(i);
        }
    }
    return nullptr;
}

bool make_writable(void *addr, size_t len)
{
    kern_return_t kr = vm_protect(mach_task_self(), (vm_address_t)addr, len, false,
                                  VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    return kr == KERN_SUCCESS;
}

void flush_icache(void *addr, size_t len)
{
    // Darwin 上不要用 __builtin___clear_cache：它会生成对 __clear_cache 的调用，
    // 而 iOS SDK 的 libSystem 并不导出该符号（交叉编译时表现为 undefined symbol）。
    // 官方做法就是 libkern/OSCacheControl.h 的 sys_icache_invalidate。
    sys_icache_invalidate(addr, len);
}

// 在 __got 里找一个绑定到 symbol 的槽：扫描 adrp+ldr 太慢，直接扫 __got 的值
uintptr_t *find_got_slot(const char *image, const char *symbol, uintptr_t *origOut)
{
    intptr_t slide = 0;
    const mach_header_64 *mh = image_header_for(image, &slide);
    if (!mh) return nullptr;

    // 先在目标镜像自己的导入符号里找不到名字（strip 后无 symtab），
    // 因此用「本进程里该符号的地址」反查 __got 的值是否等于它。
    void *target = nullptr;
    for (uint32_t i = 0; i < _dyld_image_count() && !target; i++) {
        const char *n = _dyld_get_image_name(i);
        if (!n) continue;
        void *h = dlopen(n, RTLD_LAZY | RTLD_NOLOAD);
        if (!h) continue;
        target = dlsym(h, symbol);
        dlclose(h);
    }
    if (!target) return nullptr;

    SegmentRange got = find_segment(mh, "__DATA_CONST", slide);
    SegmentRange got2 = find_segment(mh, "__DATA", slide);
    SegmentRange ranges[2] = { got, got2 };
    for (auto &r : ranges) {
        if (!r.ok) continue;
        uintptr_t *p = (uintptr_t *)r.start;
        for (uintptr_t *q = p; q < (uintptr_t *)r.end; q++) {
            if (*q == (uintptr_t)target) {
                if (origOut) *origOut = *q;
                return q;
            }
        }
    }
    return nullptr;
}

}  // namespace

// ------------------------------------------------------------------ objc hook
extern "C" IMP bb_hook_objc(void *clsPtr, SEL sel, IMP replacement, const char *types)
{
    Class cls = (__bridge Class)clsPtr;
    if (cls == Nil || sel == NULL || replacement == NULL) return NULL;

    Method m = class_getInstanceMethod(cls, sel);
    IMP original = m ? method_getImplementation(m) : NULL;
    const char *t = types ? types : (m ? method_getTypeEncoding(m) : "v@:");

    if (!m) {
        // 类方法走 metaclass
        Method cm = class_getClassMethod(cls, sel);
        if (cm) {
            original = method_getImplementation(cm);
            t = types ? types : method_getTypeEncoding(cm);
            class_replaceMethod(object_getClass((id)cls), sel, replacement, t);
            @synchronized (NSStringFromClass(cls)) {
                gObjcHooks.push_back({cls, sel, original, replacement, t});
            }
            return original;
        }
    }

    if (m) class_replaceMethod(cls, sel, replacement, t);
    else   class_addMethod(cls, sel, replacement, t);

    @synchronized (NSStringFromClass(cls)) {
        gObjcHooks.push_back({cls, sel, original, replacement, t});
    }
    return original;
}

// ------------------------------------------------------------------ fishhook（GOT）
extern "C" BOOL bb_hook_got(const char *image, const char *symbol,
                             uintptr_t replacement, uintptr_t *originalOut)
{
    uintptr_t orig = 0;
    uintptr_t *slot = find_got_slot(image, symbol, &orig);
    if (!slot) return false;
    if (!make_writable(slot, sizeof(*slot))) return false;
    gGotHooks.push_back({slot, orig, replacement});
    *slot = replacement;
    if (originalOut) *originalOut = orig;
    return true;
}

// ------------------------------------------------------------------ inline hook
extern "C" BOOL bb_hook_inline(uintptr_t target, const uint8_t *patch, size_t len)
{
    if (len == 0 || len > sizeof(InlineHook::saved)) return false;
    if (!make_writable((void *)target, len)) return false;
    InlineHook h{};
    h.address = target;
    h.length  = len;
    memcpy(h.saved, (const void *)target, len);
    memcpy((void *)target, patch, len);
    flush_icache((void *)target, len);
    gInlineHooks.push_back(h);
    return true;
}

extern "C" void bb_unhook_all(void)
{
    for (auto &h : gObjcHooks) {
        Method m = class_getInstanceMethod(h.cls, h.sel);
        if (m && h.original) method_setImplementation(m, h.original);
    }
    gObjcHooks.clear();

    for (auto &h : gGotHooks) {
        if (make_writable(h.slot, sizeof(*h.slot))) *h.slot = h.original;
    }
    gGotHooks.clear();

    for (auto &h : gInlineHooks) {
        if (make_writable((void *)h.address, h.length)) {
            memcpy((void *)h.address, h.saved, h.length);
            flush_icache((void *)h.address, h.length);
        }
    }
    gInlineHooks.clear();
}

// ------------------------------------------------------------------ 安装全部 hook（0xace9c8）
extern "C" void bb_hook_install_all(id rules)
{
    if (![rules isKindOfClass:[NSDictionary class]]) return;

    NSArray *hooks = rules[@"hooks"];
    if (![hooks isKindOfClass:[NSArray class]] || hooks.count == 0) {
        NSLog(@"[BBTweak] hooks_empty");
        return;
    }

    NSUInteger ok = 0, fail = 0;
    for (NSDictionary *h in hooks) {
        if (![h isKindOfClass:[NSDictionary class]]) { fail++; continue; }
        NSString *kind = h[@"kind"] ?: @"objc:";

        if ([kind hasPrefix:@"objc"]) {
            Class cls = objc_getClass([h[@"class"] UTF8String] ?: "");
            SEL   sel = NSSelectorFromString(h[@"selector"] ?: @"");
            IMP   imp = (IMP)(uintptr_t)[h[@"imp"] unsignedLongLongValue];
            if (cls == Nil || sel == NULL || imp == NULL) {
                NSLog(@"[BBTweak] hook_bridge_error: %@ %@", h[@"class"], h[@"selector"]);
                fail++;
                continue;
            }
            IMP orig = bb_hook_objc((__bridge void *)cls, sel, imp, [h[@"types"] UTF8String]);
            NSLog(@"[BBTweak] hooked -[%@ %@] orig=%p", h[@"class"], h[@"selector"], orig);
            if (orig) ok++; else fail++;

        } else if ([kind hasPrefix:@"fish"]) {
            uintptr_t orig = 0;
            uintptr_t repl = (uintptr_t)[h[@"new"] unsignedLongLongValue];
            const char *img = [h[@"image"] UTF8String] ?: "";
            const char *sym = [h[@"symbol"] UTF8String] ?: "";
            if (bb_hook_got(img, sym, repl, &orig)) ok++;
            else { NSLog(@"[BBTweak] got slot not found: %s!%s", img, sym); fail++; }

        } else {
            NSLog(@"[BBTweak] hook_bridge_error: unknown kind %@", kind);
            fail++;
        }
    }

    if (fail == 0)          NSLog(@"[BBTweak] hooks_installed (%lu)", (unsigned long)ok);
    else if (ok > 0)        NSLog(@"[BBTweak] hook_install_incomplete ok=%lu fail=%lu",
                                 (unsigned long)ok, (unsigned long)fail);
    else                    NSLog(@"[BBTweak] hook_failed");
}

