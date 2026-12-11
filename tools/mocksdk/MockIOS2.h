// MockIOS2.h —— 第二批 Foundation 声明（URLSession / 请求 / 常量）
// 单独一封，避免 MockIOS.h 过长；由 MockIOS.h 末尾 include。
#pragma once

// ---- 常用宏（Foundation 提供）----
#ifndef MAX
#define MAX(a, b) ((a) > (b) ? (a) : (b))
#endif
#ifndef MIN
#define MIN(a, b) ((a) < (b) ? (a) : (b))
#endif
#ifndef ABS
#define ABS(a) ((a) < 0 ? -(a) : (a))
#endif

// ---- 请求 / 会话 ----
@interface NSURLRequest : NSObject
+ (instancetype)requestWithURL:(NSURL *)url;
+ (instancetype)requestWithURL:(NSURL *)url cachePolicy:(NSUInteger)policy timeoutInterval:(NSTimeInterval)t;
@property (readonly, copy) NSURL *URL;
@property (readonly, copy) NSString *HTTPMethod;
@property (readonly, copy) NSData *HTTPBody;
@property (readonly) NSTimeInterval timeoutInterval;
- (NSString *)valueForHTTPHeaderField:(NSString *)field;
@end

@interface NSMutableURLRequest : NSURLRequest
@property (copy) NSString *HTTPMethod;
@property (copy) NSData *HTTPBody;
@property NSTimeInterval timeoutInterval;
- (void)setValue:(NSString *)value forHTTPHeaderField:(NSString *)field;
- (void)addValue:(NSString *)value forHTTPHeaderField:(NSString *)field;
- (void)setHTTPBodyStream:(id)stream;
@end

@interface NSURLResponse : NSObject
@property (readonly, copy) NSURL *URL;
@property (readonly) NSInteger statusCode;
@end

@interface NSHTTPURLResponse : NSURLResponse
@property (readonly, copy) NSDictionary *allHeaderFields;
@property (readonly) long long expectedContentLength;
@property (readonly) NSInteger statusCode;
- (NSString *)valueForHTTPHeaderField:(NSString *)field;
@end

@interface NSURLSessionTask : NSObject
@property (readonly) NSInteger taskIdentifier;
- (void)resume;
- (void)cancel;
@property (readonly) double countOfBytesReceived;
@property (readonly) double countOfBytesSent;
@end

@interface NSURLSessionDataTask : NSURLSessionTask
@end

@interface NSURLSessionDownloadTask : NSURLSessionTask
@end

typedef NS_ENUM(NSInteger, NSURLSessionResponseDisposition) {
    NSURLSessionResponseCancel = 0,
    NSURLSessionResponseAllow = 1,
};

@interface NSURLSession : NSObject
+ (NSURLSession *)sharedSession;
+ (NSURLSession *)sessionWithConfiguration:(id)config;
- (NSURLSessionDataTask *)dataTaskWithRequest:(NSURLRequest *)req
                            completionHandler:(void (^)(NSData *data, NSURLResponse *resp, NSError *err))handler;
- (NSURLSessionDownloadTask *)downloadTaskWithRequest:(NSURLRequest *)req
                                    completionHandler:(void (^)(NSURL *location, NSURLResponse *resp, NSError *err))handler;
- (void)invalidateAndCancel;
@end
