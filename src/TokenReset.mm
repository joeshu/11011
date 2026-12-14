// TokenReset.mm —— UI：长按手势 + 弹窗 + 剪贴板（重建）
//
// 样本证据：
//   UILongPressGestureRecognizer : initWithTarget:action:（0xc6124c 区）、
//                                  setMinimumPressDuration: / setNumberOfTouchesRequired: /
//                                  setCancelsTouchesInView: / setDelaysTouchesBegan: /
//                                  setDelaysTouchesEnded: / addGestureRecognizer:
//   BBTokenResetGestureTarget    : pressed: 0xc2ad04（state==Began 才响应）
//   UIAlertController            : 0xc39584（alertControllerWithTitle:message:preferredStyle:
//                                  + presentViewController:animated:completion:）
//   UIAlertAction                : actionWithTitle:style:handler:（0xc3cfbc）
//   剪贴板                       : 0xc3f8e0（generalPasteboard + setString:）
//   窗口                          : connectedScenes / windows / activationState /
//                                  UIWindowDidBecomeKeyNotification / isBeingDismissed

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"
#import "include/BBConfigUI.h"
#import "include/BBStoreKit.h"

static BBTokenResetGestureTarget *gTarget;
static NSMutableArray<UILongPressGestureRecognizer *> *gGestures;

static UIWindow *BBKeyWindow(void)
{
    if (@available(iOS 13.0, *)) {
        for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
            if (![scene isKindOfClass:[UIWindowScene class]]) continue;
            if (scene.activationState != UISceneActivationStateForegroundActive) continue;
            for (UIWindow *w in ((UIWindowScene *)scene).windows) {
                if (w.isKeyWindow) return w;
            }
        }
    }
    // iOS 13 以下或不走 Scene 的 fallback（API 在 15.0 标记 deprecated，-Werror 会被 pragma 压住）
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    for (UIWindow *w in [UIApplication sharedApplication].windows) {
        if (w.isKeyWindow) return w;
    }
    return [UIApplication sharedApplication].windows.firstObject;
#pragma clang diagnostic pop
}

void bb_show_machine_code_alert(void)
{
    NSString *raw   = bb_machine_code();
    NSString *shown = bb_machine_code_display();
    NSString *msg   = [NSString stringWithFormat:@"%@\n\n%@", shown, raw];

    UIAlertController *ac =
        [UIAlertController alertControllerWithTitle:@"BBTweak"
                                            message:msg
                                     preferredStyle:UIAlertControllerStyleAlert];

    [ac addAction:[UIAlertAction actionWithTitle:@"复制机器码"
                                           style:UIAlertActionStyleDefault
                                         handler:^(UIAlertAction *a) {
        (void)a;
        [UIPasteboard generalPasteboard].string = raw;       // 0xc3f8e0
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"打开配置"
                                           style:UIAlertActionStyleDefault
                                         handler:^(UIAlertAction *a) {
        (void)a;
        bb_config_show();                                    // ConfigUI.mm 的 TabBar 界面
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"刷新收据"
                                           style:UIAlertActionStyleDefault
                                         handler:^(UIAlertAction *a) {
        (void)a;
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            NSError *err = nil;
            BBStoreKitResult *r = bb_storekit_validate_receipt(&err);
            bb_log_append(@"[UI] 收据 status=%d verified=%d %@",
                          (int)r.status, (int)r.verified, r.detail ?: @"");
            dispatch_async(dispatch_get_main_queue(), ^{
                if (r.status == BBStoreKitStatusOK) {
                    [[BBRuntime shared] updateAuthState:BBAuthStateVerified];
                    [[BBRuntime shared] installHooksIfAuthorized];
                }
            });
        });
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"重新校验授权"
                                           style:UIAlertActionStyleDefault
                                         handler:^(UIAlertAction *a) {
        (void)a;
        NSDictionary *r = bb_verify_with_backend(raw, NULL);
        if ([r[@"state"] isEqualToString:@"verified"]) {
            [[BBRuntime shared] updateAuthState:BBAuthStateVerified];
            [[BBRuntime shared] installHooksIfAuthorized];
        }
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"重置授权"
                                           style:UIAlertActionStyleDestructive
                                         handler:^(UIAlertAction *a) {
        (void)a;
        bb_keychain_remove(bb_keychain_open(@"BBTweak", @"token"), @"token_saved");
        [[BBRuntime shared] updateAuthState:BBAuthStateNotAuthorized];
        [[BBRuntime shared] updateHookState:BBHookStateNotAuthorized];
    }]];
    [ac addAction:[UIAlertAction actionWithTitle:@"关闭"
                                           style:UIAlertActionStyleCancel
                                         handler:nil]];

    UIViewController *top = BBKeyWindow().rootViewController;
    while (top.presentedViewController && !top.presentedViewController.isBeingDismissed) {
        top = top.presentedViewController;
    }
    if (top == nil) return;
    [top presentViewController:ac animated:YES completion:nil];
}

static void BBAttachGestures(void)
{
    UIWindow *w = BBKeyWindow();
    if (w == nil) return;

    if (gTarget == nil)   gTarget = [BBTokenResetGestureTarget new];
    if (gGestures == nil) gGestures = [NSMutableArray array];

    for (UILongPressGestureRecognizer *g in gGestures) {
        if (g.view == w) return;                    // 已挂过
    }

    UILongPressGestureRecognizer *g =
        [[UILongPressGestureRecognizer alloc] initWithTarget:gTarget action:@selector(pressed:)];
    g.minimumPressDuration = 3.0;                   // setMinimumPressDuration:
    g.numberOfTouchesRequired = 1;                  // setNumberOfTouchesRequired:
    g.cancelsTouchesInView = NO;                    // setCancelsTouchesInView:
    g.delaysTouchesBegan = NO;                      // setDelaysTouchesBegan:
    g.delaysTouchesEnded = NO;                      // setDelaysTouchesEnded:
    [w addGestureRecognizer:g];
    [gGestures addObject:g];
}

static void BBWindowBecameKey(CFNotificationCenterRef center, void *observer,
                              CFNotificationName name, const void *object,
                              CFDictionaryRef info)
{
    (void)center; (void)observer; (void)name; (void)object; (void)info;
    dispatch_async(dispatch_get_main_queue(), ^{
        BBAttachGestures();
    });
}

extern "C" void bb_install_ui(void)
{
    if (gTarget == nil) gTarget = [BBTokenResetGestureTarget new];
    CFNotificationCenterAddObserver(CFNotificationCenterGetLocalCenter(), NULL,
                                    BBWindowBecameKey,
                                    (__bridge CFStringRef)UIWindowDidBecomeKeyNotification,
                                    NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
    CFNotificationCenterAddObserver(CFNotificationCenterGetLocalCenter(), NULL,
                                    BBWindowBecameKey,
                                    (__bridge CFStringRef)UIWindowDidBecomeVisibleNotification,
                                    NULL, CFNotificationSuspensionBehaviorDeliverImmediately);
    BBAttachGestures();
}

extern "C" void bb_uninstall_ui(void)
{
    for (UILongPressGestureRecognizer *g in gGestures) {
        [g.view removeGestureRecognizer:g];
    }
    [gGestures removeAllObjects];
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetLocalCenter(), NULL,
                                       (__bridge CFStringRef)UIWindowDidBecomeKeyNotification, NULL);
    CFNotificationCenterRemoveObserver(CFNotificationCenterGetLocalCenter(), NULL,
                                       (__bridge CFStringRef)UIWindowDidBecomeVisibleNotification, NULL);
}
