// MockExt.h —— 新增模块（StoreKit2Bridge / ConfigUI / XPCBridge）需要的补充声明
//
// 只做声明，供 clang -fsyntax-only 检查语法/类型/ARC；不参与链接、无实现。
// 被 UIKit/UIKit.h 与 StoreKit/StoreKit.h 一起 include。
#pragma once

#include <stdarg.h>

// ============================================================ 通用宏 / 基础类型
#ifndef NS_FORMAT_FUNCTION
#define NS_FORMAT_FUNCTION(F, A) __attribute__((format(__NSString__, F, A)))
#endif
#ifndef NS_ASSUME_NONNULL_BEGIN
#define NS_ASSUME_NONNULL_BEGIN
#define NS_ASSUME_NONNULL_END
#endif

typedef unsigned short unichar;

@class UIScrollView;
@class UILabel;
@class UITableView;
@class UITabBar;
@class UIWindow;

// ============================================================ Foundation 补充

@interface NSDateFormatter : NSObject
@property (nonatomic, copy) NSString *dateFormat;
@property (nonatomic, retain) id locale;
@property (nonatomic, retain) id timeZone;
- (NSString *)stringFromDate:(NSDate *)date;
- (NSDate *)dateFromString:(NSString *)string;
@end

@interface NSLocale : NSObject
- (instancetype)initWithLocaleIdentifier:(NSString *)ident;
@end

@interface NSTimeZone : NSObject
+ (instancetype)timeZoneForSecondsFromGMT:(NSInteger)seconds;
+ (instancetype)localTimeZone;
+ (instancetype)systemTimeZone;
@end

@interface NSValue : NSObject
@end

@interface NSIndexPath : NSObject
+ (instancetype)indexPathForRow:(NSInteger)row inSection:(NSInteger)section;
@property (nonatomic, readonly) NSInteger row;
@property (nonatomic, readonly) NSInteger section;
@property (nonatomic, readonly) NSInteger item;
@end

@interface NSIndexSet : NSObject
@end

// NSDictionary / NSArray 的 mutableCopy
@interface NSObject (MockCopy)
- (id)mutableCopy;
- (id)copy;
@end

// NSString 补充（format 变参）
@interface NSString (MockFormat)
- (instancetype)initWithFormat:(NSString *)fmt arguments:(va_list)args;
+ (instancetype)stringWithFormat:(NSString *)fmt, ...;
- (NSString *)stringByAppendingString:(NSString *)s;
- (NSString *)lastPathComponent;
- (NSArray<NSString *> *)componentsSeparatedByString:(NSString *)sep;
- (BOOL)isEqualToString:(NSString *)s;
- (BOOL)hasPrefix:(NSString *)s;
- (BOOL)hasSuffix:(NSString *)s;
- (unichar)characterAtIndex:(NSUInteger)i;
- (NSString *)stringByReplacingOccurrencesOfString:(NSString *)a withString:(NSString *)b;
- (NSData *)dataUsingEncoding:(NSUInteger)enc;
- (const char *)UTF8String;
@property (nonatomic, readonly) NSUInteger length;
@property (nonatomic, readonly) NSInteger integerValue;
@property (nonatomic, readonly) long long longLongValue;
@property (nonatomic, readonly) double doubleValue;
@property (nonatomic, readonly) float floatValue;
@property (nonatomic, readonly) BOOL boolValue;
@property (nonatomic, readonly) int intValue;
@end

// NSBundle 补充
@interface NSBundle (MockStoreKit)
@property (nonatomic, readonly) NSURL *appStoreReceiptURL;
+ (instancetype)mainBundle;
@property (nonatomic, readonly) NSString *bundleIdentifier;
@end

// NSError 补充
@interface NSError (MockLocalized)
@property (nonatomic, readonly) NSString *localizedDescription;
+ (instancetype)errorWithDomain:(NSString *)domain code:(NSInteger)code userInfo:(id)info;
@end

extern NSString *const NSLocalizedDescriptionKey;
extern NSString *const NSLocalizedFailureReasonErrorKey;

// NSData 补充
@interface NSData (MockContents)
+ (instancetype)dataWithContentsOfURL:(NSURL *)url options:(NSUInteger)opt error:(id *)err;
+ (instancetype)dataWithBytes:(const void *)bytes length:(NSUInteger)len;
@property (nonatomic, readonly) const void *bytes;
@property (nonatomic, readonly) NSUInteger length;
@end

// ============================================================ CommonCrypto 补充

#ifndef CC_SHA256_DIGEST_LENGTH
#define CC_SHA256_DIGEST_LENGTH 32
#endif
typedef uint32_t CC_LONG;
extern unsigned char *CC_SHA256(const void *data, CC_LONG len, unsigned char *md);
extern unsigned char *CC_SHA1(const void *data, CC_LONG len, unsigned char *md);
extern unsigned char *CC_MD5(const void *data, CC_LONG len, unsigned char *md);

// ============================================================ Security 补充

typedef struct __SecCertificate *SecCertificateRef;
typedef struct __SecPolicy      *SecPolicyRef;
typedef struct __SecTrust       *SecTrustRef;
typedef const struct __CFArray  *CFArrayRef;
typedef struct __CFError       *CFErrorRef;
// OSStatus 已在 MockIOS.h 里 typedef 为 long，这里不重复定义
// errSecSuccess 在 SecurityMock.h 里是宏；单独 include UIKit 时补一个
#ifndef errSecSuccess
#define errSecSuccess 0
#endif

SecCertificateRef SecCertificateCreateWithData(const void *allocator, CFTypeRef data);
SecPolicyRef      SecPolicyCreateBasicX509(void);
OSStatus          SecTrustCreateWithCertificates(CFTypeRef certs, SecPolicyRef policy,
                                                 SecTrustRef *trust);
OSStatus          SecTrustSetAnchorCertificates(SecTrustRef trust, CFTypeRef anchorCerts);
OSStatus          SecTrustSetAnchorCertificatesOnly(SecTrustRef trust, bool only);
bool              SecTrustEvaluateWithError(SecTrustRef trust, CFErrorRef *error);

// ============================================================ StoreKit 补充

@interface SKPayment : NSObject
@end

@interface SKPaymentTransaction : NSObject
@property (nonatomic, readonly) NSString *transactionIdentifier;
@property (nonatomic, readonly) id originalTransaction;
@property (nonatomic, readonly) id payment;
@end

@interface SKPaymentQueue : NSObject
+ (instancetype)defaultQueue;
- (void)restoreCompletedTransactions;
- (void)addTransactionObserver:(id)observer;
- (void)removeTransactionObserver:(id)observer;
@property (nonatomic, readonly) NSArray<SKPaymentTransaction *> *transactions;
@end

@protocol SKPaymentTransactionObserver <NSObject>
@end

// ============================================================ UIKit 补充（列表/表单）

typedef NS_ENUM(NSInteger, UITableViewStyle) {
    UITableViewStylePlain = 0,
    UITableViewStyleGrouped,
    UITableViewStyleInsetGrouped,
};

typedef NS_ENUM(NSInteger, UITableViewCellStyle) {
    UITableViewCellStyleDefault = 0,
    UITableViewCellStyleValue1,
    UITableViewCellStyleValue2,
    UITableViewCellStyleSubtitle,
};

typedef NS_ENUM(NSInteger, UITableViewCellSelectionStyle) {
    UITableViewCellSelectionStyleNone = 0,
    UITableViewCellSelectionStyleBlue,
    UITableViewCellSelectionStyleGray,
    UITableViewCellSelectionStyleDefault,
};

typedef NS_ENUM(NSInteger, UITableViewCellAccessoryType) {
    UITableViewCellAccessoryNone = 0,
    UITableViewCellAccessoryDisclosureIndicator,
    UITableViewCellAccessoryDetailDisclosureButton,
    UITableViewCellAccessoryCheckmark,
};

typedef NS_ENUM(NSInteger, UITableViewScrollPosition) {
    UITableViewScrollPositionNone = 0,
    UITableViewScrollPositionTop,
    UITableViewScrollPositionMiddle,
    UITableViewScrollPositionBottom,
};

typedef NS_ENUM(NSInteger, UIBarButtonSystemItem) {
    UIBarButtonSystemItemDone = 0,
    UIBarButtonSystemItemCancel,
    UIBarButtonSystemItemEdit,
    UIBarButtonSystemItemSave,
    UIBarButtonSystemItemAdd,
    UIBarButtonSystemItemFlexibleSpace,
    UIBarButtonSystemItemFixedSpace,
    UIBarButtonSystemItemCompose,
    UIBarButtonSystemItemReply,
    UIBarButtonSystemItemAction,
    UIBarButtonSystemItemOrganize,
    UIBarButtonSystemItemBookmarks,
    UIBarButtonSystemItemSearch,
    UIBarButtonSystemItemRefresh,
    UIBarButtonSystemItemStop,
    UIBarButtonSystemItemCamera,
    UIBarButtonSystemItemTrash,
    UIBarButtonSystemItemPlay,
    UIBarButtonSystemItemPause,
    UIBarButtonSystemItemRewind,
    UIBarButtonSystemItemFastForward,
    UIBarButtonSystemItemUndo,
    UIBarButtonSystemItemRedo,
    UIBarButtonSystemItemPageCurl,
    UIBarButtonSystemItemClose,
};

typedef NS_ENUM(NSInteger, UIControlState) {
    UIControlStateNormal = 0,
};

@interface UIImage : NSObject
+ (instancetype)systemImageNamed:(NSString *)name;
@end

@interface UIFont : NSObject
+ (instancetype)monospacedSystemFontOfSize:(CGFloat)size weight:(CGFloat)weight;
+ (instancetype)systemFontOfSize:(CGFloat)size;
@end

extern const CGFloat UIFontWeightRegular;
extern const CGFloat UIFontWeightMedium;
extern const CGFloat UIFontWeightBold;

@interface UIColor : NSObject
+ (instancetype)systemBackgroundColor;
+ (instancetype)labelColor;
+ (instancetype)secondaryLabelColor;
+ (instancetype)systemRedColor;
+ (instancetype)systemGreenColor;
@end

@interface UITabBarItem : NSObject
- (instancetype)initWithTitle:(NSString *)title image:(UIImage *)image tag:(NSInteger)tag;
@end

@interface UITabBar : NSObject
@property (nonatomic, retain) id standardAppearance;
@property (nonatomic, retain) id scrollEdgeAppearance;
@end

@interface UITabBarAppearance : NSObject
- (void)configureWithDefaultBackground;
@end

@interface UIBarButtonItem : NSObject
- (instancetype)initWithBarButtonSystemItem:(UIBarButtonSystemItem)item
                                     target:(id)target
                                     action:(SEL)action;
- (instancetype)initWithTitle:(NSString *)title
                       style:(NSInteger)style
                      target:(id)target
                      action:(SEL)action;
@end

@interface UINavigationItem : NSObject
@property (nonatomic, retain) UIBarButtonItem *rightBarButtonItem;
@property (nonatomic, retain) NSArray<UIBarButtonItem *> *rightBarButtonItems;
@property (nonatomic, retain) UIBarButtonItem *leftBarButtonItem;
@property (nonatomic, copy) NSString *title;
@end

@interface UITableViewCell : NSObject
- (instancetype)initWithStyle:(UITableViewCellStyle)style
              reuseIdentifier:(NSString *)reuse;
@property (nonatomic, readonly) UILabel *textLabel;
@property (nonatomic, readonly) UILabel *detailTextLabel;
@property (nonatomic) UITableViewCellSelectionStyle selectionStyle;
@property (nonatomic) UITableViewCellAccessoryType accessoryType;
@end

@interface UILabel : NSObject
@property (nonatomic, copy) NSString *text;
@property (nonatomic) NSInteger numberOfLines;
@property (nonatomic, retain) UIFont *font;
@end

@interface UIView (MockFrame)
@property (nonatomic) CGRect frame;
@property (nonatomic) CGRect bounds;
@property (nonatomic) CGPoint contentOffset;
@property (nonatomic) CGSize contentSize;
@property (nonatomic, retain) UIColor *backgroundColor;
- (void)addSubview:(UIView *)v;
@end

@interface UITableView : UIView
- (instancetype)initWithFrame:(CGRect)frame style:(UITableViewStyle)style;
- (void)reloadData;
- (id)dequeueReusableCellWithIdentifier:(NSString *)ident;
- (void)deselectRowAtIndexPath:(NSIndexPath *)ip animated:(BOOL)anim;
- (void)scrollToRowAtIndexPath:(NSIndexPath *)ip
                atScrollPosition:(UITableViewScrollPosition)pos
                        animated:(BOOL)anim;
@property (nonatomic, readonly) id refreshControl;
@property (nonatomic, retain) id tableHeaderView;
@end

@interface UIRefreshControl : NSObject
- (void)endRefreshing;
- (void)beginRefreshing;
@end

@interface UITableViewController : UIViewController
- (instancetype)initWithStyle:(UITableViewStyle)style;
@property (nonatomic, readonly) UITableView *tableView;
@property (nonatomic, readonly) UIRefreshControl *refreshControl;
@end

@interface UITabBarController (MockItems)
@property (nonatomic, copy) NSArray<UIViewController *> *viewControllers;
@property (nonatomic) NSUInteger selectedIndex;
@property (nonatomic, readonly) UITabBar *tabBar;
@end

@interface UINavigationController (MockRoot)
- (instancetype)initWithRootViewController:(UIViewController *)vc;
@end

@interface UIViewController (MockExt)
@property (nonatomic, readonly) UINavigationItem *navigationItem;
@property (nonatomic, retain) UITabBarItem *tabBarItem;
- (void)viewDidLoad;
- (void)viewWillAppear:(BOOL)animated;
- (void)viewWillDisappear:(BOOL)animated;
@property (nonatomic, readonly) UIViewController *presentedViewController;
@property (nonatomic, readonly) BOOL isBeingDismissed;
- (void)dismissViewControllerAnimated:(BOOL)flag completion:(void (^)(void))completion;
@end

@interface UIApplication (MockExt)
+ (instancetype)sharedApplication;
@property (nonatomic, readonly) id connectedScenes;
@property (nonatomic, readonly) UIWindow *keyWindow;
@property (nonatomic, readonly) NSArray<UIWindow *> *windows;
@end

@interface UIWindow (MockExt)
- (instancetype)initWithFrame:(CGRect)frame;
@property (nonatomic) double windowLevel;
@property (nonatomic) BOOL hidden;
@property (nonatomic, readonly) BOOL isKeyWindow;
@property (nonatomic, retain) UIViewController *rootViewController;
@property (nonatomic, retain) UIScene *windowScene;
- (void)makeKeyAndVisible;
- (void)makeKeyWindow;
@end

extern const double UIWindowLevelNormal;
extern const double UIWindowLevelAlert;

@interface UIActivityViewController : UIViewController
- (instancetype)initWithActivityItems:(id)items applicationActivities:(id)activities;
@end

@interface UIScrollView : UIView
@property (nonatomic) CGPoint contentOffset;
@property (nonatomic) CGSize contentSize;
@end

@interface UIPasteboard (MockExt)
+ (instancetype)generalPasteboard;
@property (nonatomic, copy) NSString *string;
@end

extern NSString *const UIWindowDidBecomeKeyNotification;
extern NSString *const UIWindowDidBecomeVisibleNotification;

// ============================================================ CoreFoundation 最小集

typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef struct __CFData *CFMutableDataRef;
typedef const struct __CFData *CFDataRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef const struct __CFArray *CFArrayRef2;

typedef struct __CFMessagePort *CFMessagePortRef;
typedef struct __CFRunLoopSource *CFRunLoopSourceRef;
typedef struct __CFRunLoop *CFRunLoopRef;
typedef long CFIndex;
typedef int32_t SInt32;
typedef unsigned char Boolean;
typedef double CFTimeInterval;
typedef const struct __CFAllocator *CFAllocatorRef;
typedef CFTypeRef CFArrayCallBacks;
typedef unsigned long CFOptionFlags;

typedef CFDataRef (*CFMessagePortCallBack)(CFMessagePortRef local, SInt32 msgid,
                                           CFDataRef data, void *info);

typedef struct {
    CFIndex version;
    void *info;
    const void *retain;
    const void *release;
    const void *copyDescription;
} CFMessagePortContext;

extern const CFAllocatorRef kCFAllocatorDefault;
extern const CFArrayCallBacks kCFTypeArrayCallBacks;
extern const CFStringRef kCFRunLoopCommonModes;
extern const CFStringRef kCFRunLoopDefaultMode;

extern const SInt32 kCFMessagePortSuccess;
extern const SInt32 kCFMessagePortSendTimeout;
extern const SInt32 kCFMessagePortReceiveTimeout;
extern const CFStringRef kCFMessagePortReceiveReply;

CFMessagePortRef CFMessagePortCreateLocal(CFAllocatorRef allocator, CFStringRef name,
                                          CFMessagePortCallBack callout,
                                          CFMessagePortContext *context,
                                          Boolean *shouldFreeInfo);
CFMessagePortRef CFMessagePortCreateRemote(CFAllocatorRef allocator, CFStringRef name);
CFRunLoopSourceRef CFMessagePortCreateRunLoopSource(CFAllocatorRef allocator,
                                                    CFMessagePortRef local, CFIndex order);
SInt32 CFMessagePortSendRequest(CFMessagePortRef remote, SInt32 msgid, CFDataRef data,
                                CFTimeInterval sendTimeout, CFTimeInterval rcvTimeout,
                                CFStringRef replyMode, CFDataRef *returnData);
void CFMessagePortInvalidate(CFMessagePortRef port);
CFRunLoopRef CFRunLoopGetMain(void);
void CFRunLoopAddSource(CFRunLoopRef rl, CFRunLoopSourceRef source, CFStringRef mode);
void CFRunLoopRemoveSource(CFRunLoopRef rl, CFRunLoopSourceRef source, CFStringRef mode);
void CFRelease(CFTypeRef cf);
CFTypeRef CFRetain(CFTypeRef cf);

// ARC 桥接（clang 内建，这里只补声明让 -fsyntax-only 过）
id CFBridgingRelease(CFTypeRef X);
CFTypeRef CFBridgingRetain(id X);

// ============================================================ objc runtime 补充

extern SEL NSSelectorFromString(NSString *name);
extern Class NSClassFromString(NSString *name);

typedef struct objc_method *Method;
extern Method class_getInstanceMethod(Class cls, SEL name);
extern IMP method_setImplementation(Method m, IMP imp);
extern IMP class_getMethodImplementation(Class cls, SEL name);
extern void objc_msgSend(void);

// ============================================================ 运动事件（摇一摇）

typedef NS_ENUM(NSInteger, UIEventSubtype) {
    UIEventSubtypeNone = 0,
    UIEventSubtypeMotionShake = 13,
};

typedef NS_ENUM(NSInteger, UIEventType) {
    UIEventTypeTouches = 0,
    UIEventTypeMotion,
    UIEventTypeRemoteControl,
    UIEventTypePresses,
};

@interface UIEvent : NSObject
@property (nonatomic, readonly) UIEventType type;
@property (nonatomic, readonly) UIEventSubtype subtype;
@end

// ============================================================ 其余补充类型
// NSRange / NSMakeRange 已在 MockIOS.h 定义，这里不再重复

#ifndef DISPATCH_QUEUE_SERIAL
#define DISPATCH_QUEUE_SERIAL NULL
#endif
#ifndef DISPATCH_QUEUE_CONCURRENT
#define DISPATCH_QUEUE_CONCURRENT ((void *)1)
#endif

// dispatch 补充（dispatch_queue_t 已在 MockIOS.h 里 typedef 为 void *）
extern dispatch_queue_t dispatch_queue_create(const char *label, void *attr);
extern dispatch_queue_t dispatch_get_main_queue(void);
extern dispatch_queue_t dispatch_get_global_queue(long identifier, unsigned long flags);
extern void dispatch_async(dispatch_queue_t q, void (^block)(void));
extern void dispatch_sync(dispatch_queue_t q, void (^block)(void));
extern void dispatch_once(void *predicate, void (^block)(void));

@interface NSNumber (MockValues)
@property (nonatomic, readonly) long long longLongValue;
@property (nonatomic, readonly) long longValue;
@property (nonatomic, readonly) int intValue;
@property (nonatomic, readonly) NSInteger integerValue;
@property (nonatomic, readonly) double doubleValue;
@property (nonatomic, readonly) float floatValue;
@property (nonatomic, readonly) BOOL boolValue;
@property (nonatomic, readonly) unsigned long long unsignedLongLongValue;
@end

@interface NSArray (MockRange)
- (NSArray *)subarrayWithRange:(NSRange)range;
- (id)objectAtIndexedSubscript:(NSUInteger)i;
@property (nonatomic, readonly) NSUInteger count;
@property (nonatomic, readonly) id firstObject;
@property (nonatomic, readonly) id lastObject;
@end

@interface NSMutableArray (MockRange)
- (void)addObject:(id)o;
- (void)removeObjectAtIndex:(NSUInteger)i;
- (void)removeAllObjects;
@end

@interface NSDictionary (MockSubscript)
- (id)objectForKeyedSubscript:(id)key;
- (id)objectForKey:(id)key;
@property (nonatomic, readonly) NSArray *allKeys;
@end

@interface NSMutableDictionary (MockSubscript)
- (void)setObject:(id)o forKeyedSubscript:(id)key;
@end
