// BBTweak.h —— 重建的对外接口。所有注释里的地址是 BBTweak-2.2.1.dylib 的 VA。
#pragma once
#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>

#ifdef __cplusplus
#include <cstdint>
#include <string>
#include <vector>
#include <memory>
#endif

NS_ASSUME_NONNULL_BEGIN

// ---------------------------------------------------------------- 错误域
// 解密串：AS_E_TIMEOUT / AS_E_HTTP_ (0xf3xxxx) 与 NSError 建站
extern NSString *const BBErrorDomain;        // initWithDomain:code:userInfo: ×3

// ---------------------------------------------------------------- 运行时状态
// 解密串：not_started / verified / not_authorized / authorization_failed /
//         token_saved / version_not_supported / build_not_supported /
//         bbversion_too_old / startup_error  (0xf7cafb..0xf7d250)
typedef NS_ENUM(NSInteger, BBAuthState) {
    BBAuthStateNotStarted = 0,
    BBAuthStateVerified,
    BBAuthStateNotAuthorized,
    BBAuthStateAuthorizationFailed,
    BBAuthStateVersionNotSupported,
    BBAuthStateBuildNotSupported,
    BBAuthStateBBVersionTooOld,
    BBAuthStateStartupError,
};

// hook 状态机（0xace9c8 引用的串）
typedef NS_ENUM(NSInteger, BBHookState) {
    BBHookStateEmpty = 0,        // hooks_empty
    BBHookStatePending,          // hooks_pending
    BBHookStateUnchanged,        // hooks_unchanged
    BBHookStateInstalled,        // hooks_installed
    BBHookStateIncomplete,       // hook_install_incomplete
    BBHookStateRestartRequired,  // hook_restart_required
    BBHookStateNotAuthorized,    // hook_not_authorized
    BBHookStateFailed,           // hook_failed
    BBHookStateBridgeError,      // hook_bridge_error
};

@interface BBRuntime : NSObject
@property (nonatomic, readonly) BBAuthState authState;
@property (nonatomic, readonly) BBHookState hookState;
@property (nonatomic, copy, readonly) NSString *machineCode;   // 长按弹窗展示
+ (instancetype)shared;
- (void)startup;                                    // Tweak.xm 构造里调用
- (BOOL)authorizeWithReceipt:(nullable NSData *)receipt;      // 0xc47ec0
- (void)installHooksIfAuthorized;                   // 0xace9c8
- (void)updateHookState:(BBHookState)state;         // 由 Activation.mm 的轮询回调设置
- (void)updateAuthState:(BBAuthState)state;
@end

// ---------------------------------------------------------------- ObjC 桥接层
// 与 dylib 的 5 个类一一对应（method list 见 analysis_objc.json）
#ifdef __cplusplus
struct as_value;                                     // 见 ASValue.cpp
#endif

@interface ASShieldObject : NSObject
#ifdef __cplusplus
- (instancetype)initWithShieldValue:(const as_value *)value;   // 0x85c058
- (const as_value *)copyShieldValue;                           // 0x85c94c
#endif
@end

@interface ASAsyncTask : NSObject
- (instancetype)initWithShieldObject:(id)obj error:(NSError **)error;             // 0x8728ec
- (void)cancel;                                                                   // 0x8731e0
- (BOOL)observeOnQueue:(dispatch_queue_t)queue completion:(id)cb error:(NSError **)error; // 0x873a68
@end

@interface ASHttpProgress : NSObject
- (instancetype)initWithSnapshot:(const void *)snapshot;      // 0x8963d4
@property (nonatomic, readonly) unsigned long uploadedBytes;
@property (nonatomic, readonly) unsigned long downloadedBytes;
@property (nonatomic, readonly) long uploadTotal;
@property (nonatomic, readonly) long downloadTotal;
@property (nonatomic, readonly) unsigned long attempt;
@property (nonatomic, readonly) unsigned long redirect;
@property (nonatomic, copy, readonly) NSString *status;
@end

@interface ASHttpProgressSubscription : NSObject
- (instancetype)initWithProgress:(id)progress
                           queue:(dispatch_queue_t)queue
              intervalMilliseconds:(unsigned long)interval
                         handler:(id)handler
                           error:(NSError **)error;           // 0x897ce8
- (void)cancel;                                               // 0x89868c
@end

@interface BBTokenResetGestureTarget : NSObject <UIGestureRecognizerDelegate>
- (void)pressed:(UILongPressGestureRecognizer *)recognizer;    // 0xc2ad04
- (BOOL)gestureRecognizer:(id)g
    shouldRecognizeSimultaneouslyWithGestureRecognizer:(id)other; // 0xc2d9e8
@end

NS_ASSUME_NONNULL_END
