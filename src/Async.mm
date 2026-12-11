// Async.mm —— aishield::async 的宿主侧实现（重建）
//
// 样本证据（__TEXT,__const 明文类型名 + 解密串）：
//   aishield::async::Task / Outcome / Pool / Executor / Cancellation / CompletionSource
//   Timeout / Failure / dispatchTo(OS_dispatch_queue*)
//   Task::subscribe(function<void(function<void()>)>, function<void(Outcome)>)
//   状态串：queued / running / succeeded / cancelled / timed_out / failed / retrying
//   报错串：executor shutdown / thread constructor failed / stop handler failed
//   脚本可见 native：async_delay / async_status / async_cancel / async_result / async_error
//
// 宿主侧语义（与 ObjC 桥 ASAsyncTask 对应）：
//   句柄 = 一个异步任务；delay 到期后置 succeeded；cancel 立即置 cancelled；
//   超时置 timed_out；未完成时 result/error 为空。

#import <Foundation/Foundation.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"

typedef NS_ENUM(long, BBAsyncStatus) {
    BBAsyncStatusQueued    = 0,
    BBAsyncStatusRunning   = 1,
    BBAsyncStatusSucceeded = 2,
    BBAsyncStatusCancelled = 3,
    BBAsyncStatusTimedOut  = 4,
    BBAsyncStatusFailed    = 5,
};

@interface BBAsyncTaskRecord : NSObject
@property (nonatomic, copy)   NSString *handle;
@property (nonatomic, assign) BBAsyncStatus status;
@property (nonatomic, strong) id result;
@property (nonatomic, strong) id error;
@property (nonatomic, assign) BOOL cancelled;
@end

@implementation BBAsyncTaskRecord
@end

static NSMutableDictionary<NSString *, BBAsyncTaskRecord *> *gTasks;
static NSLock *gTaskLock;

static void BBAsyncInit(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gTasks = [NSMutableDictionary dictionary];
        gTaskLock = [NSLock new];
    });
}

static BBAsyncTaskRecord *BBAsyncTaskMake(id result)
{
    BBAsyncInit();
    static unsigned long long seq = 1;
    BBAsyncTaskRecord *r = [BBAsyncTaskRecord new];
    [gTaskLock lock];
    r.handle = [NSString stringWithFormat:@"async-%llu-%p", seq++, (void *)r];
    r.status = BBAsyncStatusQueued;
    r.result = result;
    gTasks[r.handle] = r;
    [gTaskLock unlock];
    return r;
}

static BBAsyncTaskRecord *BBAsyncTaskGet(id handle)
{
    if (![handle isKindOfClass:[NSString class]]) return nil;
    BBAsyncInit();
    [gTaskLock lock];
    BBAsyncTaskRecord *r = gTasks[handle];
    [gTaskLock unlock];
    return r;
}

id bb_async_delay(double seconds)                             // async_delay
{
    BBAsyncTaskRecord *r = BBAsyncTaskMake(nil);
    r.status = BBAsyncStatusRunning;
    NSTimeInterval delay = MAX(seconds, 0);
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(delay * NSEC_PER_SEC)),
                   dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        @autoreleasepool {
            if (r.cancelled) return;
            r.status = BBAsyncStatusSucceeded;
            r.result = @(delay);
        }
    });
    return r.handle;
}

long bb_async_status(id handle)                                // async_status
{
    BBAsyncTaskRecord *r = BBAsyncTaskGet(handle);
    return r ? (long)r.status : (long)BBAsyncStatusFailed;
}

BOOL bb_async_cancel(id handle)                                // async_cancel
{
    BBAsyncTaskRecord *r = BBAsyncTaskGet(handle);
    if (r == nil) return NO;
    if (r.status == BBAsyncStatusSucceeded || r.status == BBAsyncStatusCancelled) return NO;
    r.cancelled = YES;
    r.status = BBAsyncStatusCancelled;
    return YES;
}

id bb_async_result(id handle)                                  // async_result
{
    BBAsyncTaskRecord *r = BBAsyncTaskGet(handle);
    if (r == nil) return nil;
    if (r.status != BBAsyncStatusSucceeded) return nil;
    return r.result;
}

id bb_async_error(id handle)                                   // async_error
{
    BBAsyncTaskRecord *r = BBAsyncTaskGet(handle);
    if (r == nil) {
        return [NSError errorWithDomain:BBErrorDomain
                                   code:-1
                               userInfo:@{ NSLocalizedDescriptionKey : @"invalid" }];
    }
    switch (r.status) {
        case BBAsyncStatusCancelled:
            return [NSError errorWithDomain:BBErrorDomain
                                       code:-2
                                   userInfo:@{ NSLocalizedDescriptionKey : @"cancelled" }];
        case BBAsyncStatusTimedOut:
            return [NSError errorWithDomain:BBErrorDomain
                                       code:-3
                                   userInfo:@{ NSLocalizedDescriptionKey : @"timed_out" }];
        case BBAsyncStatusFailed:
            return [NSError errorWithDomain:BBErrorDomain
                                       code:-4
                                   userInfo:@{ NSLocalizedDescriptionKey : @"failed" }];
        default:
            return r.error;
    }
}
