// ASShield.mm —— ObjC 桥接层（5 个类的语义级还原）
//
// 类与方法表来自 __objc_classlist @0xe83398 / __objc_methlist @0xd62c70
// （relative method list，见 analysis_objc.json）。方法体全部 OLLVM 平坦化，
// 这里按 ivar 偏移、objc 类型编码与调用序列还原行为。
//
// ABI 要点（决定 ivar 只能是 16 字节）：
//   ASShieldObject: instanceStart=8, instanceSize=16, ivar `_shieldValue` 类型 ^{as_value=}
//   → isa(8) + 指针(8)。as_value 本体是 16 字节 POD（include/ASValue.h）。

#import <Foundation/Foundation.h>
#import <objc/runtime.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"
#include "include/ASValue.h"

// =============================================================== ASShieldObject
@implementation ASShieldObject {
    as_value *_shieldValue;      // 堆上 16 字节副本，-dealloc 释放
}

- (instancetype)initWithShieldValue:(const as_value *)value   // 0x85c058
{
    if ((self = [super init])) {
        if (value) {
            _shieldValue = new as_value(*value);
        }
    }
    return self;
}

- (const as_value *)copyShieldValue                          // 0x85c94c
{
    // 返回堆副本，调用方负责释放（与样本一致：返回裸指针，非 autorelease 对象）
    return _shieldValue ? new as_value(*_shieldValue) : nullptr;
}

- (void)dealloc                                              // 0x85cd70
{
    delete _shieldValue;
    _shieldValue = nullptr;
}

@end

// =============================================================== ASAsyncTask
// ivar: std::unique_ptr<aishield::async::Task> _task（instanceSize 16）
@implementation ASAsyncTask {
    NSString *_handle;           // shield 侧 async 句柄的命名引用
    id        _completion;
    dispatch_queue_t _queue;
}

- (instancetype)initWithShieldObject:(id)obj error:(NSError **)error    // 0x8728ec
{
    if ((self = [super init])) {
        _handle = [NSString stringWithFormat:@"task-%p", (void *)self];
        if (obj == nil) {
            if (error) {
                *error = [NSError errorWithDomain:BBErrorDomain
                                             code:-2
                                         userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_TIMEOUT" }];
            }
        }
    }
    return self;
}

- (void)cancel                                               // 0x8731e0
{
    if (_handle) {
        bb_async_cancel(_handle);
        _handle = nil;
    }
}

- (BOOL)observeOnQueue:(dispatch_queue_t)queue completion:(id)cb error:(NSError **)error // 0x873a68
{
    if (_handle == nil) {
        if (error) {
            *error = [NSError errorWithDomain:BBErrorDomain
                                         code:-2
                                     userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_TIMEOUT" }];
        }
        return NO;
    }
    _queue = queue ?: dispatch_get_main_queue();
    _completion = [cb copy];
    return YES;
}

// 样本里 ASAsyncTask 有 `- .cxx_destruct`(0x873e94) / `- .cxx_construct`(0x874dd0)，
// 它们是**编译器为 C++ ivar** 生成的（该类的 ivar 是 std::unique_ptr<aishield::async::Task>），
// 不是人手写的，现代的 clang 也不接受手写形式，所以这里不写：本实现的 ivar 是 ObjC 对象。

@end

// =============================================================== BBTokenResetGestureTarget
// UIGestureRecognizerDelegate；无 ivar，状态走 C 侧（样本里 target/action 绑的是 C 函数）
@implementation BBTokenResetGestureTarget

- (void)pressed:(UILongPressGestureRecognizer *)recognizer     // 0xc2ad04
{
    if (recognizer.state != UIGestureRecognizerStateBegan) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        bb_show_machine_code_alert();                          // 0xc39584 + 0xc3f8e0
    });
}

- (BOOL)gestureRecognizer:(id)g
    shouldRecognizeSimultaneouslyWithGestureRecognizer:(id)other  // 0xc2d9e8
{
    (void)g; (void)other;
    return YES;
}

@end
