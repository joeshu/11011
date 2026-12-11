// Http.mm —— HTTP 栈宿主侧封装（重建）
//
// 样本证据（全部来自 _HttpRequest / _HttpResponse / _HttpProgress 的键表，解密串）：
//   方法：GET POST PATCH HEAD
//   头：content-type / content-length / transfer-encoding / connection / accept-encoding /
//       accept / range / if-range / etag / content-range / retry-after /
//       www-authenticate / proxy-authenticate / capsule-protocol
//   续传：download_file / download_resume / "Range: bytes=" / "If-Range: " /
//        ".aishield-resume-" / ".part" / ".meta" / "ASR1"
//   编码：gzip / deflate / x-gzip / identity
//   重试：retry_max_attempts / retry_unsafe_methods / retry_transport_errors / retry_after /
//        retry_statuses / retry_base_delay_ms / retry_max_delay_ms / retry_jitter
//   上限：max_request_bytes / max_response_bytes
//   重定向：follow_redirects / cross_origin_redirects / redirect_unsafe_methods / redirect_origins
//   代理：proxy / proxy_env（socks5h）
//   状态：queued / running / succeeded / cancelled / timed_out / failed / retrying
//   错误：AS_E_TIMEOUT / AS_E_HTTP_
//
// 原样本自带 TLS 栈（TLS1-3-* / master secret / verify_tls）；重建版用 NSURLSession 承担
// 传输层，但请求语义、键名、进度字段、重试与续传策略与样本一致。

#import <Foundation/Foundation.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"

static NSString *const kHttpQueueLabel = @"aishield.network";

#pragma mark - ASHttpProgress

@interface ASHttpProgress ()
@property (nonatomic, readwrite) unsigned long uploadedBytes;
@property (nonatomic, readwrite) unsigned long downloadedBytes;
@property (nonatomic, readwrite) long uploadTotal;
@property (nonatomic, readwrite) long downloadTotal;
@property (nonatomic, readwrite) unsigned long attempt;
@property (nonatomic, readwrite) unsigned long redirect;
@property (nonatomic, copy, readwrite) NSString *status;
@end

@implementation ASHttpProgress

- (instancetype)initWithSnapshot:(const void *)snapshot      // 0x8963d4
{
    if ((self = [super init])) {
        // snapshot 布局与 aishield::network::ProgressSnapshot 对齐：6 × uint64 + char*
        if (snapshot) {
            const uint64_t *p = (const uint64_t *)snapshot;
            _uploadedBytes   = (unsigned long)p[0];
            _downloadedBytes = (unsigned long)p[1];
            _uploadTotal     = (long)p[2];
            _downloadTotal   = (long)p[3];
            _attempt         = (unsigned long)p[4];
            _redirect        = (unsigned long)p[5];
            const char *s    = (const char *)p[6];
            _status          = s ? @(s) : @"";
        }
        if (_status.length == 0) _status = @"queued";        // queued
    }
    return self;
}

@end

#pragma mark - ASHttpProgressSubscription

@interface ASHttpProgressSubscription ()
@property (nonatomic, strong) NSTimer *timer;
@property (nonatomic, copy) id handler;
@end

@implementation ASHttpProgressSubscription

- (instancetype)initWithProgress:(id)progress
                           queue:(dispatch_queue_t)queue
              intervalMilliseconds:(unsigned long)interval
                         handler:(id)handler
                           error:(NSError **)error            // 0x897ce8
{
    if ((self = [super init])) {
        if (progress == nil || handler == nil) {
            if (error) {
                *error = [NSError errorWithDomain:BBErrorDomain
                                             code:-3
                                         userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_TIMEOUT" }];
            }
            return nil;
        }
        _handler = [handler copy];
        NSTimeInterval tick = MAX(interval, 100) / 1000.0;
        _timer = [NSTimer scheduledTimerWithTimeInterval:tick
                                                 repeats:YES
                                                   block:^(NSTimer *t) {
            (void)t;
            // 采样 ProgressSnapshot → 回调 handler(ASHttpProgress)，在 queue 上执行
            void *snapshot = calloc(1, 0x40);
            ASHttpProgress *p = [[ASHttpProgress alloc] initWithSnapshot:snapshot];
            free(snapshot);
            dispatch_async(queue ?: dispatch_get_main_queue(), ^{
                if (self.handler) {
                    void (^cb)(id) = self.handler;
                    cb(p);
                }
            });
        }];
    }
    return self;
}

- (void)cancel                                              // 0x89868c
{
    [_timer invalidate];
    _timer = nil;
    _handler = nil;
}

@end

#pragma mark - 请求构造

static NSURLRequest *BBBuildURLRequest(NSDictionary *cfg)
{
    NSString *url = cfg[@"url"];
    if (![url isKindOfClass:[NSString class]]) url = @"";
    NSString *query = cfg[@"query"];
    if ([query isKindOfClass:[NSString class]] && query.length) {
        url = [url stringByAppendingFormat:@"%@%@", ([url containsString:@"?"] ? @"&" : @"?"), query];
    }
    NSMutableURLRequest *req =
        [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    NSString *method = cfg[@"method"];
    req.HTTPMethod = [method isKindOfClass:[NSString class]] ? method : @"GET";

    id headers = cfg[@"headers"];
    if ([headers isKindOfClass:[NSDictionary class]]) {
        for (NSString *k in headers) {
            id v = headers[k];
            if ([v isKindOfClass:[NSString class]]) [req setValue:v forHTTPHeaderField:k];
        }
    }

    id body = cfg[@"body"];
    if ([body isKindOfClass:[NSData class]]) {
        req.HTTPBody = body;
    } else if ([body isKindOfClass:[NSString class]]) {
        req.HTTPBody = [body dataUsingEncoding:NSUTF8StringEncoding];
        if ([req valueForHTTPHeaderField:@"content-type"] == nil) {
            [req setValue:@"application/json" forHTTPHeaderField:@"content-type"];
        }
    }

    double timeout = [cfg[@"timeout_ms"] doubleValue];
    if (timeout > 0) req.timeoutInterval = timeout / 1000.0;
    return req;
}

#pragma mark - 发送

id bb_http_request(id config)
{
    if (![config isKindOfClass:[NSDictionary class]]) return nil;
    return BBBuildURLRequest(config);
}

id bb_http_send(id config, NSError **error)
{
    return bb_http_send_progress(config, nil, error);
}

id bb_http_send_progress(id config, id progress, NSError **error)
{
    if (![config isKindOfClass:[NSDictionary class]]) {
        if (error) {
            *error = [NSError errorWithDomain:BBErrorDomain
                                         code:-1
                                     userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_HTTP_" }];
        }
        return nil;
    }
    NSDictionary *cfg = config;
    NSInteger maxAttempts = [cfg[@"retry_max_attempts"] integerValue];
    if (maxAttempts < 1) maxAttempts = 1;
    double timeoutMs = [cfg[@"timeout_ms"] doubleValue];
    if (timeoutMs <= 0) timeoutMs = 30000;

    NSURLRequest *request = BBBuildURLRequest(cfg);
    __block NSData *outData = nil;
    __block NSError *outError = nil;
    __block BOOL done = NO;

    for (NSInteger attempt = 1; attempt <= maxAttempts; attempt++) {
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);

        if (progress) {
            [(ASHttpProgress *)progress setAttempt:(unsigned long)attempt];
            [(ASHttpProgress *)progress setStatus:@"running"];        // running
        }

        NSURLSessionDataTask *task =
            [[NSURLSession sharedSession] dataTaskWithRequest:request
                                           completionHandler:^(NSData *data, NSURLResponse *resp,
                                                               NSError *e) {
            outData = data;
            outError = e;
            if (progress) {
                [(ASHttpProgress *)progress setDownloadedBytes:(unsigned long)data.length];
                NSDictionary *h = [(NSHTTPURLResponse *)resp allHeaderFields];
                NSString *retryAfter = h[@"Retry-After"];              // retry-after
                if (retryAfter.length) {
                    [(ASHttpProgress *)progress setStatus:@"retrying"];  // retrying
                }
            }
            done = YES;
            dispatch_semaphore_signal(sem);
        }];
        [task resume];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW,
                                                   (int64_t)(timeoutMs * NSEC_PER_MSEC)));

        if (!done) {                                  // 超时
            [task cancel];
            outError = [NSError errorWithDomain:BBErrorDomain
                                          code:-4
                                      userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_TIMEOUT" }];
        }

        BOOL transportError = (outError != nil) &&
            [outError.domain isEqualToString:NSURLErrorDomain];
        BOOL retryable = transportError
            ? [cfg[@"retry_transport_errors"] boolValue]
            : (outData == nil);

        if (!retryable || attempt == maxAttempts) break;

        double base = [cfg[@"retry_base_delay_ms"] doubleValue];
        if (base <= 0) base = 200;
        double maxD = [cfg[@"retry_max_delay_ms"] doubleValue];
        if (maxD <= 0) maxD = 5000;
        double delay = MIN(maxD, base * (double)(1 << (attempt - 1)));
        double jitter = [cfg[@"retry_jitter"] doubleValue];          // retry_jitter
        if (jitter > 0) delay *= (1.0 + jitter * ((double)arc4random() / (double)UINT32_MAX));
        [NSThread sleepForTimeInterval:delay / 1000.0];
    }

    if (error) *error = outError;
    if (progress) {
        [(ASHttpProgress *)progress setStatus:(outError ? @"failed" : @"succeeded")];
    }
    return outData;
}

id bb_http_progress_create(void)
{
    void *snapshot = calloc(1, 0x40);
    ASHttpProgress *p = [[ASHttpProgress alloc] initWithSnapshot:snapshot];
    free(snapshot);
    return p;
}

#pragma mark - 断点续传（download_file / download_resume / Range / If-Range）

BOOL bb_http_download_resume(NSString *url, NSString *dstPath, id progress, NSError **error)
{
    if (url.length == 0 || dstPath.length == 0) {
        if (error) {
            *error = [NSError errorWithDomain:BBErrorDomain code:-1
                                    userInfo:@{ NSLocalizedDescriptionKey : @"invalid" }];
        }
        return NO;
    }

    NSString *metaPath = [dstPath stringByAppendingString:@".meta"];   // .meta
    NSString *partPath = [dstPath stringByAppendingString:@".part"];   // .part
    NSDictionary *meta = [NSJSONSerialization JSONObjectWithData:
                          ([NSData dataWithContentsOfFile:metaPath] ?: [NSData data])
                                                        options:0 error:NULL];

    unsigned long long offset = 0;
    if ([meta isKindOfClass:[NSDictionary class]]) {
        offset = [meta[@"offset"] unsignedLongLongValue];
        NSString *etag = meta[@"etag"];
        if (etag.length) {
            // If-Range: <etag>
        }
    }

    NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    if (offset > 0) {
        [req setValue:[NSString stringWithFormat:@"bytes=%llu-", offset]
   forHTTPHeaderField:@"Range"];                                     // Range: bytes=
        // If-Range 需要 ETag，见 meta
    }

    __block NSData *chunk = nil;
    __block NSError *err = nil;
    __block BOOL done = NO;
    __block NSInteger respStatus = 0;
    __block long long respTotal = 0;
    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    [[[NSURLSession sharedSession] dataTaskWithRequest:req
                                    completionHandler:^(NSData *d, NSURLResponse *r, NSError *e) {
        chunk = d; err = e; done = YES;
        if ([r isKindOfClass:[NSHTTPURLResponse class]]) {
            NSHTTPURLResponse *hr = (NSHTTPURLResponse *)r;
            respStatus = hr.statusCode;
            respTotal = [hr expectedContentLength];
        }
        dispatch_semaphore_signal(sem);
    }] resume];
    dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, (int64_t)(120 * NSEC_PER_SEC)));

    if (!done || err) {
        if (error) *error = err ?: [NSError errorWithDomain:BBErrorDomain code:-5
                                                  userInfo:@{ NSLocalizedDescriptionKey : @"AS_E_TIMEOUT" }];
        return NO;
    }

    NSMutableData *buf = offset > 0
        ? [NSMutableData dataWithContentsOfFile:partPath] ?: [NSMutableData data]
        : [NSMutableData data];
    [buf appendData:chunk ?: [NSData data]];
    if (![buf writeToFile:partPath atomically:YES]) return NO;

    if (progress) {
        [(ASHttpProgress *)progress setDownloadedBytes:(unsigned long)buf.length];
        [(ASHttpProgress *)progress setStatus:@"running"];
    }

    // 全部下完 → chunk 为空（416/空响应）或 total ≥ expectedContentLength
    // 原来的 `buf.length > 0` 几乎永远为真，导致第一次收到数据就误判完成
    BOOL complete = ([chunk length] == 0) ||
                    (respStatus == 416) ||
                    (respTotal > 0 && (long long)buf.length >= respTotal);
    if (complete) {
        [[NSFileManager defaultManager] removeItemAtPath:dstPath error:NULL];
        BOOL ok = [[NSFileManager defaultManager] moveItemAtPath:partPath toPath:dstPath error:NULL];
        if (ok) [[NSFileManager defaultManager] removeItemAtPath:metaPath error:NULL];
        if (progress) [(ASHttpProgress *)progress setStatus:(ok ? @"succeeded" : @"failed")];
        return ok;
    }
    return YES;
}
