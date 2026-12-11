// UIKitMock.h —— UIKit 类型声明（仅 -fsyntax-only）
#pragma once
#include "MockIOS.h"

typedef NS_ENUM(NSInteger, UIAlertControllerStyle) {
    UIAlertControllerStyleActionSheet = 0,
    UIAlertControllerStyleAlert = 1,
};
typedef NS_ENUM(NSInteger, UIAlertActionStyle) {
    UIAlertActionStyleDefault = 0,
    UIAlertActionStyleCancel = 1,
    UIAlertActionStyleDestructive = 2,
};
typedef NS_ENUM(NSInteger, UIGestureRecognizerState) {
    UIGestureRecognizerStatePossible = 0,
    UIGestureRecognizerStateBegan = 1,
    UIGestureRecognizerStateChanged = 2,
    UIGestureRecognizerStateEnded = 3,
    UIGestureRecognizerStateCancelled = 4,
    UIGestureRecognizerStateFailed = 5,
};
typedef NS_ENUM(NSInteger, UISceneActivationState) {
    UISceneActivationStateUnattached = -1,
    UISceneActivationStateForegroundActive = 0,
    UISceneActivationStateForegroundInactive = 1,
    UISceneActivationStateBackground = 2,
};
typedef struct { CGFloat x, y; } CGPoint;
typedef struct { CGFloat width, height; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct CGColor *CGColorRef;

extern NSString *const UIWindowDidBecomeKeyNotification;
extern NSString *const UIWindowDidBecomeVisibleNotification;
extern NSString *const UIWindowDidResignKeyNotification;

@class UIView, UIWindow, UIViewController, UIScreen;

@interface UIResponder : NSObject
@end

@interface UIView : UIResponder
@property (nonatomic) CGRect frame;
@property (nonatomic, strong) id superview;
@property (nonatomic, copy) NSArray *subviews;
@property (nonatomic) BOOL userInteractionEnabled;
@property (nonatomic) BOOL hidden;
- (void)addGestureRecognizer:(id)g;
- (void)removeGestureRecognizer:(id)g;
- (void)addSubview:(UIView *)v;
- (void)removeFromSuperview;
@end

@interface UIWindow : UIView
@property (nonatomic, strong) UIViewController *rootViewController;
@property (nonatomic, readonly) NSInteger windowLevel;
@property (nonatomic, readonly, getter=isKeyWindow) BOOL keyWindow;
@property (nonatomic, strong) id windowScene;
- (void)makeKeyAndVisible;
@end

@interface UIScene : NSObject
@property (nonatomic, readonly) UISceneActivationState activationState;
@property (nonatomic, readonly, copy) NSString *title;
@end

@interface UIWindowScene : UIScene
@property (nonatomic, readonly, copy) NSArray<UIWindow *> *windows;
@end

@interface UIScreen : NSObject
+ (UIScreen *)mainScreen;
@property (nonatomic, readonly) CGRect bounds;
@end

@protocol UIGestureRecognizerDelegate <NSObject>
@optional
- (BOOL)gestureRecognizer:(id)g shouldRecognizeSimultaneouslyWithGestureRecognizer:(id)other;
- (BOOL)gestureRecognizerShouldBegin:(id)g;
@end

@interface UIGestureRecognizer : NSObject
- (instancetype)initWithTarget:(id)target action:(SEL)action;
@property (nonatomic, readonly) UIGestureRecognizerState state;
@property (nonatomic, strong) id view;
@property (nonatomic, weak) id delegate;
@property (nonatomic) BOOL cancelsTouchesInView;
@property (nonatomic) BOOL delaysTouchesBegan;
@property (nonatomic) BOOL delaysTouchesEnded;
@property (nonatomic) BOOL enabled;
@end

@interface UILongPressGestureRecognizer : UIGestureRecognizer
@property (nonatomic) NSTimeInterval minimumPressDuration;
@property (nonatomic) NSInteger numberOfTouchesRequired;
@property (nonatomic) CGFloat allowableMovement;
@end

@interface UITapGestureRecognizer : UIGestureRecognizer
@property (nonatomic) NSInteger numberOfTapsRequired;
@end

@interface UIViewController : UIResponder
@property (nonatomic, strong) UIView *view;
@property (nonatomic, readonly) UIViewController *presentedViewController;
@property (nonatomic, readonly) UIViewController *presentingViewController;
@property (nonatomic, readonly) BOOL isBeingDismissed;
@property (nonatomic, readonly) BOOL isBeingPresented;
@property (nonatomic, copy) NSString *title;
- (void)presentViewController:(UIViewController *)vc animated:(BOOL)flag completion:(void (^)(void))completion;
- (void)dismissViewControllerAnimated:(BOOL)flag completion:(void (^)(void))completion;
@end

@interface UINavigationController : UIViewController
@property (nonatomic, readonly) NSArray *viewControllers;
@property (nonatomic, readonly) UIViewController *topViewController;
@property (nonatomic, readonly) UIViewController *visibleViewController;
@end

@interface UITabBarController : UIViewController
@property (nonatomic, strong) NSArray *viewControllers;
@property (nonatomic, readonly) UIViewController *selectedViewController;
@property (nonatomic) NSUInteger selectedIndex;
@end

@interface UIAlertAction : NSObject
+ (instancetype)actionWithTitle:(NSString *)title
                          style:(UIAlertActionStyle)style
                        handler:(void (^)(UIAlertAction *action))handler;
@property (nonatomic, readonly, copy) NSString *title;
@property (nonatomic, readonly) UIAlertActionStyle style;
@property (nonatomic, getter=isEnabled) BOOL enabled;
@end

@interface UIAlertController : UIViewController
+ (instancetype)alertControllerWithTitle:(NSString *)title
                                 message:(NSString *)message
                          preferredStyle:(UIAlertControllerStyle)style;
- (void)addAction:(UIAlertAction *)action;
@property (nonatomic, readonly) NSArray<UIAlertAction *> *actions;
@property (nonatomic, copy) NSString *title;
@property (nonatomic, copy) NSString *message;
@end

@interface UIPasteboard : NSObject
+ (UIPasteboard *)generalPasteboard;
@property (nonatomic, copy) NSString *string;
@property (nonatomic, copy) NSArray *strings;
@end

@interface UIApplication : UIResponder
+ (UIApplication *)sharedApplication;
@property (nonatomic, readonly) NSArray<UIWindow *> *windows;
@property (nonatomic, readonly) id connectedScenes;
@property (nonatomic, readonly) id delegate;
- (BOOL)canOpenURL:(id)url;
@end
