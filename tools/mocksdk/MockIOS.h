// MockIOS.h —— 仅用于 `clang -fsyntax-only` 的假 SDK（无实现、无 ABI）
//
// 目的：本机没有 Apple SDK，但可以用 clang 把 ObjC/ObjC++ 源码**真正解析一遍**，
// 抓语法错误、类型不匹配、ARC 违规、方法签名缺失。所有类型只做声明，
// 不参与链接（-fsyntax-only 不产出目标码）。
#pragma once

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <sys/types.h>

// ============================================================ 基础类型
typedef signed char        BOOL;
typedef long               NSInteger;
typedef unsigned long      NSUInteger;
typedef double             CGFloat;
typedef double             NSTimeInterval;
typedef long               OSStatus;

#define YES ((BOOL)1)
#define NO  ((BOOL)0)
#ifndef nil
#define nil ((id)0)
#endif
#ifndef Nil
#define Nil ((Class)0)
#endif

typedef struct objc_object  *id;
typedef struct objc_class   *Class;
typedef struct objc_selector *SEL;
typedef id (*IMP)(id, SEL, ...);

typedef struct _NSZone NSZone;

#define NS_ENUM(_type, _name) enum _name : _type _name; enum _name : _type
#define NS_OPTIONS(_type, _name) enum _name : _type _name; enum _name : _type
#define NS_CLOSED_ENUM(_type, _name) enum _name : _type _name; enum _name : _type
#define NS_ASSUME_NONNULL_BEGIN _Pragma("clang assume_nonnull begin")
#define NS_ASSUME_NONNULL_END   _Pragma("clang assume_nonnull end")
#define NS_DESIGNATED_INITIALIZER
#define NS_UNAVAILABLE
#define NS_SWIFT_NAME(x)
#define API_AVAILABLE(...)
#define API_DEPRECATED(...)
#ifndef __IPHONE_OS_VERSION_MAX_ALLOWED
#define __IPHONE_OS_VERSION_MAX_ALLOWED 160400
#endif

// ============================================================ ObjC 运行时
typedef struct objc_method *Method;
typedef struct objc_ivar   *Ivar;
typedef struct objc_property *objc_property_t;
typedef struct objc_category *Category;

// 前置声明（后面的 @interface 互相引用）
@class Protocol, NSData, NSArray, NSDictionary, NSError, NSURL, NSString, NSMutableString;
@class NSNumber, NSNull, NSLock, NSTimer, NSFileHandle, NSProcessInfo, NSBundle;

typedef struct _NSRange { NSUInteger location; NSUInteger length; } NSRange;
static inline NSRange NSMakeRange(NSUInteger l, NSUInteger len) { NSRange r = {l, len}; return r; }

typedef enum NSComparisonResult : NSInteger NSComparisonResult;
enum NSComparisonResult : NSInteger {
    NSOrderedAscending = -1, NSOrderedSame = 0, NSOrderedDescending = 1
};

// ARC / @synchronized / @autoreleasepool 需要的运行时函数
int  objc_sync_enter(id obj);
int  objc_sync_exit(id obj);
void *objc_autoreleasePoolPush(void);
void  objc_autoreleasePoolPop(void *token);
id    objc_retain(id obj);
void  objc_release(id obj);
id    objc_autorelease(id obj);
id    objc_retainAutoreleasedReturnValue(id obj);
id    objc_autoreleaseReturnValue(id obj);
void  objc_storeStrong(id *location, id obj);
void  objc_destroyWeak(id *location);
id    objc_loadWeakRetained(id *location);
id    objc_initWeak(id *location, id obj);

Class objc_getClass(const char *name);
Class object_getClass(id obj);
const char *object_getClassName(id obj);
const char *class_getName(Class cls);
Class class_getSuperclass(Class cls);
Method class_getInstanceMethod(Class cls, SEL name);
Method class_getClassMethod(Class cls, SEL name);
BOOL class_addMethod(Class cls, SEL name, IMP imp, const char *types);
IMP class_replaceMethod(Class cls, SEL name, IMP imp, const char *types);
IMP method_getImplementation(Method m);
IMP method_setImplementation(Method m, IMP imp);
const char *method_getTypeEncoding(Method m);
SEL method_getName(Method m);
SEL sel_registerName(const char *str);
const char *sel_getName(SEL sel);
Ivar class_getInstanceVariable(Class cls, const char *name);
ptrdiff_t ivar_getOffset(Ivar v);
NSString *NSStringFromClass(Class cls);
NSString *NSStringFromSelector(SEL sel);
SEL NSSelectorFromString(NSString *name);
NSString *NSStringFromProtocol(Protocol *p);

// ============================================================ 基础协议 / NSObject
@protocol NSObject
- (BOOL)isEqual:(id)object;
@property (readonly) NSUInteger hash;
@property (readonly) Class superclass;
- (Class)class;
- (instancetype)self;
- (BOOL)isKindOfClass:(Class)aClass;
- (BOOL)isMemberOfClass:(Class)aClass;
- (BOOL)respondsToSelector:(SEL)aSelector;
- (BOOL)conformsToProtocol:(Protocol *)aProtocol;
- (id)performSelector:(SEL)aSelector;
- (NSString *)description;
@property (readonly, copy) NSString *debugDescription;
@end

__attribute__((objc_root_class))
@interface NSObject <NSObject>
+ (instancetype)alloc;
+ (instancetype)new;
+ (Class)class;
+ (instancetype)initialize;
- (instancetype)init;
- (void)dealloc;
- (id)copy;
- (id)mutableCopy;
- (id)copyWithZone:(NSZone *)zone;
- (BOOL)isKindOfClass:(Class)aClass;
- (BOOL)respondsToSelector:(SEL)aSelector;
- (id)valueForKey:(NSString *)key;
- (void)setValue:(id)value forKey:(NSString *)key;
@property (readonly) NSUInteger hash;
@property (readonly) Class superclass;
@property (readonly, copy) NSString *description;
@property (readonly, copy) NSString *debugDescription;
@end

// ============================================================ 容器 / 值对象
@interface NSString : NSObject
+ (instancetype)string;
+ (instancetype)stringWithUTF8String:(const char *)s;
+ (instancetype)stringWithFormat:(NSString *)fmt, ...;
+ (instancetype)stringWithCString:(const char *)s encoding:(NSUInteger)enc;
- (instancetype)initWithUTF8String:(const char *)s;
- (instancetype)initWithBytes:(const void *)bytes length:(NSUInteger)len encoding:(NSUInteger)enc;
- (instancetype)initWithData:(NSData *)data encoding:(NSUInteger)enc;
- (const char *)UTF8String;
- (const char *)cStringUsingEncoding:(NSUInteger)enc;
- (NSUInteger)length;
- (NSUInteger)lengthOfBytesUsingEncoding:(NSUInteger)enc;
- (BOOL)isEqualToString:(NSString *)other;
- (BOOL)hasPrefix:(NSString *)prefix;
- (BOOL)hasSuffix:(NSString *)suffix;
- (BOOL)containsString:(NSString *)s;
- (NSRange)rangeOfString:(NSString *)s;
- (NSComparisonResult)compare:(NSString *)s;
- (NSString *)stringByAppendingString:(NSString *)s;
- (NSString *)stringByAppendingFormat:(NSString *)fmt, ...;
- (NSString *)stringByAppendingPathComponent:(NSString *)comp;
- (NSString *)stringByDeletingLastPathComponent;
- (NSString *)stringByReplacingOccurrencesOfString:(NSString *)a withString:(NSString *)b;
- (NSArray *)componentsSeparatedByString:(NSString *)sep;
- (NSString *)substringFromIndex:(NSUInteger)i;
- (NSString *)substringToIndex:(NSUInteger)i;
- (NSString *)substringWithRange:(NSRange)r;
- (NSData *)dataUsingEncoding:(NSUInteger)enc;
- (NSInteger)integerValue;
- (int)intValue;
- (long long)longLongValue;
- (unsigned long long)unsignedLongLongValue;
- (double)doubleValue;
- (float)floatValue;
- (BOOL)boolValue;
- (NSString *)lowercaseString;
- (NSString *)uppercaseString;
- (NSString *)pathExtension;
- (NSString *)lastPathComponent;
- (NSString *)stringByDeletingPathExtension;
- (NSString *)stringByStandardizingPath;
- (NSString *)stringByResolvingSymlinksInPath;
@end

@interface NSMutableString : NSString
+ (instancetype)stringWithCapacity:(NSUInteger)capacity;
- (instancetype)initWithCapacity:(NSUInteger)capacity;
- (void)appendString:(NSString *)s;
- (void)appendFormat:(NSString *)fmt, ...;
- (void)setString:(NSString *)s;
@end

@interface NSNumber : NSObject
+ (NSNumber *)numberWithBool:(BOOL)v;
+ (NSNumber *)numberWithInt:(int)v;
+ (NSNumber *)numberWithLongLong:(long long)v;
+ (NSNumber *)numberWithLong:(long)v;
+ (NSNumber *)numberWithInteger:(NSInteger)v;
+ (NSNumber *)numberWithUnsignedInteger:(NSUInteger)v;
+ (NSNumber *)numberWithUnsignedLongLong:(unsigned long long)v;
+ (NSNumber *)numberWithDouble:(double)v;
- (BOOL)boolValue;
- (int)intValue;
- (long long)longLongValue;
- (unsigned long long)unsignedLongLongValue;
- (double)doubleValue;
- (NSString *)stringValue;
@end

@interface NSNull : NSObject
+ (NSNull *)null;
@end

@interface NSData : NSObject
+ (instancetype)data;
+ (instancetype)dataWithBytes:(const void *)bytes length:(NSUInteger)len;
+ (instancetype)dataWithContentsOfFile:(NSString *)path;
+ (instancetype)dataWithContentsOfURL:(NSURL *)url;
- (instancetype)initWithBytes:(const void *)bytes length:(NSUInteger)len;
- (instancetype)initWithBase64EncodedString:(NSString *)s options:(NSUInteger)opt;
- (NSString *)base64EncodedStringWithOptions:(NSUInteger)opt;
+ (instancetype)dataWithData:(NSData *)data;
+ (instancetype)dataWithBytesNoCopy:(void *)bytes length:(NSUInteger)len;
- (instancetype)initWithData:(NSData *)data;
- (NSData *)subdataWithRange:(NSRange)range;
- (BOOL)isEqualToData:(NSData *)other;
- (void)getBytes:(void *)buffer length:(NSUInteger)len;
- (BOOL)writeToFile:(NSString *)path atomically:(BOOL)flag;
@property (readonly) const void *bytes;
@property (readonly) NSUInteger length;
@end

@interface NSMutableData : NSData
+ (instancetype)dataWithLength:(NSUInteger)len;
+ (instancetype)dataWithCapacity:(NSUInteger)cap;
- (instancetype)initWithLength:(NSUInteger)len;
- (void)increaseLengthBy:(NSUInteger)extra;
- (void)appendBytes:(const void *)bytes length:(NSUInteger)len;
- (void)appendData:(NSData *)other;
- (void)setLength:(NSUInteger)len;
@property (readonly) void *mutableBytes;
@end

// 快速枚举
typedef struct { unsigned long state; __unsafe_unretained id *itemsPtr; unsigned long *mutationsPtr; unsigned long extra[5]; } NSFastEnumerationState;

@protocol NSFastEnumeration
- (NSUInteger)countByEnumeratingWithState:(NSFastEnumerationState *)state
                                  objects:(__unsafe_unretained id *)buffer
                                    count:(NSUInteger)len;
@end

@interface NSArray<__covariant ObjectType> : NSObject <NSFastEnumeration>
+ (instancetype)array;
+ (instancetype)arrayWithObjects:(const ObjectType [])objects count:(NSUInteger)cnt;
- (ObjectType)objectAtIndex:(NSUInteger)i;
- (ObjectType)objectAtIndexedSubscript:(NSUInteger)i;
- (NSUInteger)count;
- (ObjectType)firstObject;
- (ObjectType)lastObject;
- (BOOL)containsObject:(ObjectType)o;
- (NSString *)componentsJoinedByString:(NSString *)sep;
- (NSArray *)arrayByAddingObject:(ObjectType)o;
@end

@interface NSMutableArray<ObjectType> : NSArray<ObjectType>
+ (instancetype)arrayWithCapacity:(NSUInteger)n;
- (instancetype)initWithCapacity:(NSUInteger)n;
- (void)addObject:(ObjectType)o;
- (void)removeObject:(ObjectType)o;
- (void)removeObjectAtIndex:(NSUInteger)i;
- (void)removeAllObjects;
- (void)insertObject:(ObjectType)o atIndex:(NSUInteger)i;
@end

@interface NSDictionary<__covariant KeyType, __covariant ObjectType> : NSObject <NSFastEnumeration>
+ (instancetype)dictionary;
+ (instancetype)dictionaryWithObjects:(const ObjectType [])objects
                              forKeys:(const KeyType [])keys
                                count:(NSUInteger)cnt;
- (ObjectType)objectForKey:(KeyType)key;
- (ObjectType)objectForKeyedSubscript:(KeyType)key;
- (NSArray<KeyType> *)allKeys;
- (NSArray<ObjectType> *)allValues;
- (NSUInteger)count;
@end

@interface NSMutableDictionary<KeyType, ObjectType> : NSDictionary<KeyType, ObjectType>
- (void)setObject:(ObjectType)o forKey:(KeyType)k;
- (void)setObject:(ObjectType)o forKeyedSubscript:(KeyType)k;
- (void)removeObjectForKey:(KeyType)k;
- (void)removeAllObjects;
@end

@interface NSError : NSObject
+ (instancetype)errorWithDomain:(NSString *)domain code:(NSInteger)code userInfo:(NSDictionary *)dict;
@property (readonly, copy) NSString *domain;
@property (readonly) NSInteger code;
@property (readonly, copy) NSDictionary *userInfo;
@property (readonly, copy) NSString *localizedDescription;
@end

extern NSString *const NSLocalizedDescriptionKey;
extern NSString *const NSLocalizedFailureReasonErrorKey;
extern NSString *const NSURLErrorDomain;
extern NSString *const NSFileType;
extern NSString *const NSFileTypeDirectory;
extern NSString *const NSFileTypeSymbolicLink;
extern NSString *const NSFileSize;

@interface NSUUID : NSObject
+ (instancetype)UUID;
@property (readonly, copy) NSString *UUIDString;
@end

@interface NSDate : NSObject
+ (instancetype)date;
+ (instancetype)dateWithTimeIntervalSince1970:(NSTimeInterval)t;
@property (readonly) NSTimeInterval timeIntervalSince1970;
@end

@interface NSURL : NSObject
+ (instancetype)URLWithString:(NSString *)s;
+ (instancetype)fileURLWithPath:(NSString *)p;
@property (readonly, copy) NSString *path;
@property (readonly, copy) NSString *absoluteString;
@end

// ============================================================ 文件 / 进程 / 环境
@interface NSFileManager : NSObject
+ (instancetype)defaultManager;
- (BOOL)fileExistsAtPath:(NSString *)path;
- (BOOL)fileExistsAtPath:(NSString *)path isDirectory:(BOOL *)isDir;
- (NSArray<NSString *> *)contentsOfDirectoryAtPath:(NSString *)path error:(NSError **)err;
- (NSDictionary *)attributesOfItemAtPath:(NSString *)path error:(NSError **)err;
- (BOOL)createDirectoryAtPath:(NSString *)path
  withIntermediateDirectories:(BOOL)create
                   attributes:(NSDictionary *)attrs
                        error:(NSError **)err;
- (BOOL)createFileAtPath:(NSString *)path contents:(NSData *)data attributes:(NSDictionary *)attrs;
- (BOOL)removeItemAtPath:(NSString *)path error:(NSError **)err;
- (BOOL)moveItemAtPath:(NSString *)src toPath:(NSString *)dst error:(NSError **)err;
- (BOOL)copyItemAtPath:(NSString *)src toPath:(NSString *)dst error:(NSError **)err;
- (NSURL *)containerURLForSecurityApplicationGroupIdentifier:(NSString *)group;
@end

@interface NSFileHandle : NSObject
+ (instancetype)fileHandleForReadingAtPath:(NSString *)path;
+ (instancetype)fileHandleForUpdatingAtPath:(NSString *)path;
- (NSData *)readDataToEndOfFile;
- (NSData *)readDataOfLength:(NSUInteger)len;
- (void)seekToFileOffset:(unsigned long long)offset;
- (void)writeData:(NSData *)data;
- (void)closeFile;
@end

typedef struct {
    NSInteger majorVersion;
    NSInteger minorVersion;
    NSInteger patchVersion;
} NSOperatingSystemVersion;

@interface NSProcessInfo : NSObject
+ (NSProcessInfo *)processInfo;
@property (readonly, copy) NSString *processName;
@property (readonly) int processIdentifier;
@property (readonly) NSTimeInterval systemUptime;
@property (readonly) NSOperatingSystemVersion operatingSystemVersion;
@end

@interface NSBundle : NSObject
+ (instancetype)mainBundle;
+ (instancetype)bundleWithPath:(NSString *)path;
@property (readonly, copy) NSString *bundleIdentifier;
@property (readonly, copy) NSString *bundlePath;
@property (readonly, copy) NSString *executablePath;
- (id)objectForInfoDictionaryKey:(NSString *)key;
@end

@interface NSPropertyListSerialization : NSObject
+ (id)propertyListWithData:(NSData *)data
                   options:(NSUInteger)opt
                    format:(NSUInteger *)fmt
                     error:(NSError **)err;
+ (NSData *)dataWithPropertyList:(id)plist
                          format:(NSUInteger)fmt
                         options:(NSUInteger)opt
                           error:(NSError **)err;
@end

enum {
    NSPropertyListXMLFormat_v1_0 = 100,
    NSPropertyListBinaryFormat_v1_0 = 200,
    NSPropertyListMutableContainers = 1 << 0,
    NSPropertyListImmutable = 0,
};

@interface NSJSONSerialization : NSObject
+ (id)JSONObjectWithData:(NSData *)data options:(NSUInteger)opt error:(NSError **)err;
+ (NSData *)dataWithJSONObject:(id)obj options:(NSUInteger)opt error:(NSError **)err;
+ (BOOL)isValidJSONObject:(id)obj;
@end

@interface NSLock : NSObject
- (void)lock;
- (void)unlock;
- (BOOL)tryLock;
@end

@interface NSThread : NSObject
+ (void)sleepForTimeInterval:(NSTimeInterval)t;
+ (NSThread *)currentThread;
+ (BOOL)isMainThread;
@end

@interface NSTimer : NSObject
+ (NSTimer *)scheduledTimerWithTimeInterval:(NSTimeInterval)interval
                                    repeats:(BOOL)repeats
                                      block:(void (^)(NSTimer *timer))block;
+ (NSTimer *)timerWithTimeInterval:(NSTimeInterval)interval
                           repeats:(BOOL)repeats
                             block:(void (^)(NSTimer *timer))block;
- (void)invalidate;
@end

@interface NSRunLoop : NSObject
+ (NSRunLoop *)mainRunLoop;
+ (NSRunLoop *)currentRunLoop;
- (void)addTimer:(NSTimer *)timer forMode:(NSString *)mode;
@end

@interface NSException : NSObject
@property (readonly, copy) NSString *name;
@property (readonly, copy) NSString *reason;
@end

// 比较 / 编码常量
// 字符串编码
enum {
    NSUTF8StringEncoding = 4,
    NSASCIIStringEncoding = 1,
    NSUTF16LittleEndianStringEncoding = 5,
};
enum {
    NSDataBase64DecodingIgnoreUnknownCharacters = 1 << 1,
    NSDataBase64EncodingEndLineWithCarriageReturn = 0,
};

// ============================================================ CF 桥（仅声明）
typedef const void *CFTypeRef;
typedef const struct __CFString *CFStringRef;
typedef const struct __CFDictionary *CFDictionaryRef;
typedef const struct __CFAllocator *CFAllocatorRef;
typedef const struct __CFNotificationCenter *CFNotificationCenterRef;
typedef const struct __CFString *CFNotificationName;
typedef void (*CFNotificationCallback)(CFNotificationCenterRef center, void *observer,
                                     CFNotificationName name, const void *object,
                                     CFDictionaryRef info);
typedef enum {
    CFNotificationSuspensionBehaviorDeliverImmediately = 4,
    CFNotificationSuspensionBehaviorHoldUntilForeground = 1,
} CFNotificationSuspensionBehavior;
CFNotificationCenterRef CFNotificationCenterGetLocalCenter(void);
void CFNotificationCenterAddObserver(CFNotificationCenterRef center, const void *observer,
                                     CFNotificationCallback cb, CFStringRef name,
                                     const void *object, CFNotificationSuspensionBehavior behavior);
void CFNotificationCenterRemoveObserver(CFNotificationCenterRef center, const void *observer,
                                        CFStringRef name, const void *object);
id CFBridgingRelease(CFTypeRef X);
CFTypeRef CFBridgingRetain(id X);
static inline CFStringRef __CFStringMakeConstantString(const char *s) { (void)s; return (CFStringRef)0; }

// ============================================================ 函数
void NSLog(NSString *fmt, ...);
NSString *NSHomeDirectory(void);
NSString *NSTemporaryDirectory(void);

// ============================================================ dispatch
typedef void (^dispatch_block_t)(void);
typedef void *dispatch_queue_t;
typedef void *dispatch_semaphore_t;
typedef void *dispatch_source_t;
typedef void *dispatch_group_t;
typedef uint64_t dispatch_time_t;
typedef long dispatch_once_t;

#define DISPATCH_TIME_NOW 0ull
#define DISPATCH_TIME_FOREVER (~0ull)
#define NSEC_PER_SEC  1000000000ull
#define NSEC_PER_MSEC 1000000ull
#define USEC_PER_SEC  1000000ull
#define QOS_CLASS_UTILITY 0x11
#define QOS_CLASS_DEFAULT 0x15
#define QOS_CLASS_BACKGROUND 0x09
extern void *_dispatch_source_type_timer_ptr;
#define DISPATCH_SOURCE_TYPE_TIMER (&_dispatch_source_type_timer_ptr)

dispatch_queue_t dispatch_get_main_queue(void);
dispatch_queue_t dispatch_get_global_queue(long identifier, unsigned long flags);
void dispatch_async(dispatch_queue_t q, dispatch_block_t block);
void dispatch_sync(dispatch_queue_t q, dispatch_block_t block);
void dispatch_after(dispatch_time_t when, dispatch_queue_t q, dispatch_block_t block);
dispatch_time_t dispatch_time(dispatch_time_t when, int64_t delta);
void dispatch_once(dispatch_once_t *predicate, dispatch_block_t block);
dispatch_semaphore_t dispatch_semaphore_create(long value);
long dispatch_semaphore_wait(dispatch_semaphore_t sema, dispatch_time_t timeout);
long dispatch_semaphore_signal(dispatch_semaphore_t sema);
dispatch_source_t dispatch_source_create(void *type, uintptr_t handle, unsigned long mask,
                                         dispatch_queue_t queue);
void dispatch_source_set_timer(dispatch_source_t source, dispatch_time_t start,
                               uint64_t interval, uint64_t leeway);
void dispatch_source_set_event_handler(dispatch_source_t source, dispatch_block_t handler);
void dispatch_resume(dispatch_source_t object);
void dispatch_suspend(dispatch_source_t object);
void dispatch_source_cancel(dispatch_source_t source);

#include "MockIOS2.h"
