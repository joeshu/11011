// XPCBridge.mm —— 跨进程控制通道：libxpc（dlopen 动态取符号）+ CFMessagePort 兜底
//
// 原样本证据：_NDR_record（MIG stub）。MIG 生成的服务端代码在解析请求时引用 _NDR_record，
// 说明原版用 Mach 端口做跨进程通信。这里用同一层的两种现代替代：
//
//   libxpc   : xpc_connection_create_mach_service(name, queue, LISTENER)
//              —— 与 MIG 同为 Mach 消息，接口更现代；iOS 上是私有库，必须 dlsym
//   CFMsgPort: CFMessagePortCreateLocal / CFMessagePortCreateRemote
//              —— CoreFoundation 公开 API，越狱环境稳定可用
//
// 两条通道共用一套 JSON 协议，服务名分别用：
//   com.bbtweak.runtime.xpc      （xpc）
//   com.bbtweak.runtime.cfport   （CFMessagePort）
//
// 不直接链接 libxpc 的原因：它不在公开 SDK 里，链接期会 undefined symbol；
// dlsym 拿不到时只是降级到 CFMessagePort，不会让整个 dylib 加载失败。

#import <Foundation/Foundation.h>
#import <CoreFoundation/CoreFoundation.h>
#import <dlfcn.h>
#include <string.h>
#include <string>

#import "include/BBTweak.h"
#import "include/BBInternal.h"
#import "include/BBConfigUI.h"
#import "include/BBXPC.h"
#import "include/BBStoreKit.h"

NSString *const BBXPCServiceName   = @"com.bbtweak.runtime.xpc";
NSString *const BBXPCServiceNameCF = @"com.bbtweak.runtime.cfport";

// ============================================================ libxpc 动态符号

namespace {

typedef void *xpc_object_t;
typedef void *xpc_connection_t;

const uint64_t XPC_CONNECTION_MACH_SERVICE_LISTENER = 1ULL;

struct XPCSyms {
    void *handle = nullptr;

    xpc_connection_t (*conn_create)(const char *, dispatch_queue_t, uint64_t)  = nullptr;
    void (*conn_set_handler)(xpc_connection_t, void (^)(xpc_object_t))         = nullptr;
    void (*conn_resume)(xpc_connection_t)                                     = nullptr;
    void (*conn_cancel)(xpc_connection_t)                                     = nullptr;
    void (*conn_activate)(xpc_connection_t)                                   = nullptr;
    void (*conn_send)(xpc_connection_t, xpc_object_t)                         = nullptr;

    xpc_object_t (*dictionary_create)(void)                                   = nullptr;
    xpc_object_t (*dictionary_create_reply)(xpc_object_t)                     = nullptr;
    void (*dict_set_string)(xpc_object_t, const char *, const char *)          = nullptr;
    const char *(*dict_get_string)(xpc_object_t, const char *)                = nullptr;

    xpc_object_t (*conn_send_with_reply_sync)(xpc_connection_t, xpc_object_t) = nullptr;
    void (*xpc_release)(xpc_object_t) = nullptr;

    bool ok() const
    {
        return handle && conn_create && conn_set_handler &&
               (conn_resume || conn_activate) &&
               dictionary_create && dict_set_string && dict_get_string &&
               conn_send_with_reply_sync && xpc_release;
    }
};

XPCSyms gXPC;

void BBLoadXPC(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        const char *paths[] = {
            "/usr/lib/system/libxpc.dylib",
            "/usr/lib/libxpc.dylib",
            "libxpc.dylib",
        };
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            gXPC.handle = dlopen(paths[i], RTLD_LAZY | RTLD_GLOBAL);
            if (gXPC.handle) break;
        }
        if (!gXPC.handle) return;

        void *h = gXPC.handle;
#define BB_SYM(field, name) gXPC.field = (decltype(gXPC.field))dlsym(h, name)
        BB_SYM(conn_create,              "xpc_connection_create_mach_service");
        BB_SYM(conn_set_handler,         "xpc_connection_set_event_handler");
        BB_SYM(conn_resume,              "xpc_connection_resume");
        BB_SYM(conn_cancel,              "xpc_connection_cancel");
        BB_SYM(conn_activate,            "xpc_connection_activate");
        BB_SYM(conn_send,                "xpc_connection_send_message");
        BB_SYM(dictionary_create,        "xpc_dictionary_create");
        BB_SYM(dictionary_create_reply,  "xpc_dictionary_create_reply");
        BB_SYM(dict_set_string,          "xpc_dictionary_set_string");
        BB_SYM(dict_get_string,          "xpc_dictionary_get_string");
        BB_SYM(conn_send_with_reply_sync, "xpc_connection_send_message_with_reply_sync");
        BB_SYM(xpc_release,               "xpc_release");
#undef BB_SYM
    });
}

std::string JSONEncode(NSDictionary *d)
{
    if (![d isKindOfClass:[NSDictionary class]]) return "{}";
    NSData *data = [NSJSONSerialization dataWithJSONObject:d options:0 error:NULL];
    if (data == nil) return "{}";
    return std::string((const char *)data.bytes, data.length);
}

NSDictionary *JSONDecode(const void *bytes, size_t len)
{
    if (bytes == NULL || len == 0) return nil;
    NSData *d = [NSData dataWithBytes:bytes length:len];
    id obj = [NSJSONSerialization JSONObjectWithData:d options:0 error:NULL];
    return [obj isKindOfClass:[NSDictionary class]] ? obj : nil;
}

}  // namespace

// ============================================================ 状态

static xpc_connection_t  gXPCListener = nullptr;
static CFMessagePortRef  gCFLocal     = nullptr;
static CFRunLoopSourceRef gCFSource   = nullptr;
static BBXPCHandler      gHandler     = nil;
static NSString         *gChannel     = @"none";
static dispatch_queue_t  gXPCQueue    = nullptr;

BOOL bb_xpc_is_running(void)
{
    return gXPCListener != nullptr || gCFLocal != nullptr;
}

NSString *bb_xpc_channel(void) { return gChannel ?: @"none"; }

// ============================================================ libxpc 服务端

static void BBXPCStartLibxpc(NSString *serviceName)
{
    if (!gXPC.ok() || serviceName.length == 0) return;

    if (gXPCQueue == nullptr) {
        gXPCQueue = dispatch_queue_create("com.bbtweak.xpc", DISPATCH_QUEUE_SERIAL);
    }

    xpc_connection_t listener = gXPC.conn_create(serviceName.UTF8String,
                                                 gXPCQueue,
                                                 XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (listener == nullptr) return;

    // 监听端 event handler 收到的是「一条新连接」
    gXPC.conn_set_handler(listener, ^(xpc_object_t event) {
        xpc_connection_t peer = (xpc_connection_t)event;
        if (peer == nullptr) return;

        gXPC.conn_set_handler(peer, ^(xpc_object_t msg) {
            if (msg == nullptr) return;

            const char *js = gXPC.dict_get_string ? gXPC.dict_get_string(msg, "payload")
                                                  : nullptr;
            if (js == nullptr) return;

            NSDictionary *req = JSONDecode(js, strlen(js));
            if (req == nil) return;

            BBXPCHandler h = gHandler;
            NSDictionary *resp = h ? h(req) : @{ @"ok" : @0, @"error" : @"no handler" };
            std::string out = JSONEncode(resp);

            // 只有「期待回复」的消息才能 create_reply，否则回包会失败
            xpc_object_t reply = (gXPC.dictionary_create_reply && gXPC.conn_send)
                ? gXPC.dictionary_create_reply(msg) : nullptr;
            if (reply != nullptr) {
                gXPC.dict_set_string(reply, "payload", out.c_str());
                gXPC.conn_send(peer, reply);
                gXPC.xpc_release(reply);
            }
        });

        if (gXPC.conn_activate) gXPC.conn_activate(peer);
        else if (gXPC.conn_resume) gXPC.conn_resume(peer);
    });

    if (gXPC.conn_activate) gXPC.conn_activate(listener);
    else if (gXPC.conn_resume) gXPC.conn_resume(listener);

    gXPCListener = listener;
}

// ============================================================ CFMessagePort 服务端

static CFDataRef BBMessagePortCallback(CFMessagePortRef local, SInt32 msgid,
                                       CFDataRef data, void *info)
{
    (void)local; (void)info;

    NSDictionary *req = nil;
    if (data != NULL) {
        NSData *payload = (__bridge NSData *)data;
        req = JSONDecode(payload.bytes, payload.length);
    }
    if (req == nil) req = @{ @"op" : @"ping", @"msgid" : @(msgid) };

    BBXPCHandler h = gHandler;
    NSDictionary *resp = h ? h(req) : @{ @"ok" : @0, @"error" : @"no handler" };
    NSMutableDictionary *m = [resp mutableCopy] ?: [NSMutableDictionary dictionary];
    m[@"msgid"] = @(msgid);

    NSData *out = [NSJSONSerialization dataWithJSONObject:m options:0 error:NULL];
    return out ? (CFDataRef)CFBridgingRetain(out) : NULL;
}

static void BBXPCStartCFMessagePort(NSString *cfName)
{
    if (cfName.length == 0) return;

    CFMessagePortContext ctx = {0, NULL, NULL, NULL, NULL};
    Boolean shouldFree = false;
    CFMessagePortRef local = CFMessagePortCreateLocal(kCFAllocatorDefault,
                                                      (__bridge CFStringRef)cfName,
                                                      BBMessagePortCallback,
                                                      &ctx, &shouldFree);
    if (local == NULL) return;

    CFRunLoopSourceRef src = CFMessagePortCreateRunLoopSource(kCFAllocatorDefault, local, 0);
    if (src == NULL) {
        CFRelease(local);
        return;
    }
    CFRunLoopAddSource(CFRunLoopGetMain(), src, kCFRunLoopCommonModes);
    gCFLocal  = local;
    gCFSource = src;
}

// ============================================================ 启动 / 停止

BOOL bb_xpc_start(NSString *serviceName, BBXPCHandler handler)
{
    if (handler == nil) return NO;
    gHandler = [handler copy];

    BBLoadXPC();

    NSString *xpcName = serviceName.length ? serviceName : BBXPCServiceName;
    NSString *cfName  = serviceName.length
        ? [serviceName stringByAppendingString:@".cfport"]
        : BBXPCServiceNameCF;

    if (gXPCListener == nullptr) {
        BBXPCStartLibxpc(xpcName);
    }

    if (gXPCListener != nullptr) {
        gChannel = @"xpc";
    } else {
        BBXPCStartCFMessagePort(cfName);
        gChannel = (gCFLocal != nullptr) ? @"cfmessageport" : @"none";
    }

    bb_log_append(@"[XPC] start service=%@ channel=%@ running=%d",
                  xpcName, gChannel, (int)bb_xpc_is_running());
    return bb_xpc_is_running();
}

void bb_xpc_stop(void)
{
    if (gXPCListener != nullptr && gXPC.conn_cancel) {
        gXPC.conn_cancel(gXPCListener);
    }
    gXPCListener = nullptr;

    if (gCFSource) {
        CFRunLoopRemoveSource(CFRunLoopGetMain(), gCFSource, kCFRunLoopCommonModes);
        CFRelease(gCFSource);
        gCFSource = nullptr;
    }
    if (gCFLocal) {
        CFMessagePortInvalidate(gCFLocal);
        CFRelease(gCFLocal);
        gCFLocal = nullptr;
    }
    gChannel = @"none";
    gHandler = nil;
    bb_log_append(@"[XPC] stopped");
}

// ============================================================ 客户端

NSDictionary *bb_xpc_call(NSString *serviceName, NSDictionary *request,
                          NSTimeInterval timeout)
{
    if (timeout <= 0) timeout = 5.0;
    NSData *payload = [NSJSONSerialization dataWithJSONObject:request ?: @{}
                                                     options:0 error:NULL];
    if (payload == nil) return nil;

    // ① 优先 libxpc
    BBLoadXPC();
    if (gXPC.ok() && serviceName.length) {
        xpc_connection_t conn = gXPC.conn_create(serviceName.UTF8String, nullptr, 0);
        if (conn != nullptr) {
            if (gXPC.conn_activate) gXPC.conn_activate(conn);
            else if (gXPC.conn_resume) gXPC.conn_resume(conn);

            std::string js((const char *)payload.bytes, payload.length);
            xpc_object_t msg = gXPC.dictionary_create();
            gXPC.dict_set_string(msg, "payload", js.c_str());

            xpc_object_t reply = gXPC.conn_send_with_reply_sync(conn, msg);
            gXPC.xpc_release(msg);
            NSDictionary *out = nil;
            if (reply != nullptr && gXPC.dict_get_string) {
                const char *s = gXPC.dict_get_string(reply, "payload");
                if (s) out = JSONDecode(s, strlen(s));
                gXPC.xpc_release(reply);
            }
            if (gXPC.conn_cancel) gXPC.conn_cancel(conn);
            if (out) return out;
        }
    }

    // ② CFMessagePort 兜底
    NSString *cfName = serviceName.length
        ? [serviceName stringByAppendingString:@".cfport"] : BBXPCServiceNameCF;
    CFMessagePortRef remote = CFMessagePortCreateRemote(kCFAllocatorDefault,
                                                        (__bridge CFStringRef)cfName);
    if (remote == NULL) return nil;

    CFDataRef replyData = NULL;
    SInt32 st = CFMessagePortSendRequest(remote, 1,
                                         (__bridge CFDataRef)payload,
                                         timeout, timeout,
                                         kCFRunLoopDefaultMode, &replyData);
    NSDictionary *out = nil;
    if (st == kCFMessagePortSuccess && replyData != NULL) {
        NSData *d = (__bridge_transfer NSData *)replyData;
        out = JSONDecode(d.bytes, d.length);
    }
    CFMessagePortInvalidate(remote);
    CFRelease(remote);
    return out;
}

// ============================================================ 默认 handler

NSDictionary *bb_xpc_default_handler(NSDictionary *request)
{
    NSString *op = request[@"op"] ?: @"ping";
    BBRuntime *rt = [BBRuntime shared];

    if ([op isEqualToString:@"ping"]) {
        return @{ @"ok" : @1, @"pong" : @1,
                  @"impl" : bb_storekit_impl() ?: @"objc",
                  @"channel" : bb_xpc_channel() ?: @"none" };
    }

    if ([op isEqualToString:@"status"]) {
        return @{
            @"ok"       : @1,
            @"auth"     : @((long)rt.authState),
            @"hook"     : @((long)rt.hookState),
            @"code"     : rt.machineCode ?: bb_machine_code() ?: @"",
            @"storekit" : bb_storekit_impl() ?: @"objc",
            @"channel"  : bb_xpc_channel() ?: @"none",
            @"logCount" : @((long)bb_log_count()),
        };
    }

    if ([op isEqualToString:@"machine_code"]) {
        NSString *code = rt.machineCode ?: bb_machine_code();
        return @{ @"ok" : @1, @"code" : code ?: @"",
                  @"display" : bb_machine_code_display() ?: @"" };
    }

    if ([op isEqualToString:@"verify"]) {
        NSString *code = request[@"code"] ?: (rt.machineCode ?: bb_machine_code());
        if (code.length == 0) return @{ @"ok" : @0, @"error" : @"no machine code" };
        BOOL remote = [request[@"remote"] boolValue];
        NSDictionary *r = nil;
        if (remote) {
            r = bb_verify_with_backend(code, NULL);
        } else {
            int st = bb_activation_entry(code);
            r = @{ @"state" : (st == BBAuthStateVerified) ? @"verified" : @"not_authorized" };
        }
        BOOL ok = [r[@"state"] isEqualToString:@"verified"];
        if (ok) {
            [rt updateAuthState:BBAuthStateVerified];
            [rt installHooksIfAuthorized];
        }
        return @{ @"ok" : @(ok ? 1 : 0),
                  @"state" : r[@"state"] ?: @"unknown",
                  @"raw" : r ?: @{} };
    }

    if ([op isEqualToString:@"rules"]) {
        NSString *bid = request[@"bundle"] ?: [[NSBundle mainBundle] bundleIdentifier] ?: @"";
        id rules = bb_select_app_rules(bid);
        int sp = bb_select_special_case(bid);
        return @{ @"ok" : @1, @"bundle" : bid,
                  @"rules" : rules ? [rules description] : @"",
                  @"special" : @(sp) };
    }

    if ([op isEqualToString:@"log"]) {
        long limit = [request[@"limit"] longValue];
        if (limit <= 0 || limit > 4096) limit = 200;
        NSArray *all = bb_log_snapshot();
        NSUInteger start = all.count > (NSUInteger)limit
            ? all.count - (NSUInteger)limit : 0;
        NSArray *tail = [all subarrayWithRange:NSMakeRange(start, all.count - start)];
        return @{ @"ok" : @1, @"lines" : tail ?: @[], @"total" : @((long)all.count) };
    }

    if ([op isEqualToString:@"entitlements"]) {
        NSError *err = nil;
        NSArray<BBStoreKitTransaction *> *ents = bb_storekit_current_entitlements(&err);
        NSMutableArray *arr = [NSMutableArray array];
        for (BBStoreKitTransaction *t in ents) {
            [arr addObject:@{
                @"id"      : t.transactionId ?: @"",
                @"product" : t.productId ?: @"",
                @"expires" : t.expiresDate ?: @"",
                @"revoked" : @(t.revoked),
            }];
        }
        return @{ @"ok" : @1, @"items" : arr,
                  @"error" : err.localizedDescription ?: @"" };
    }

    if ([op isEqualToString:@"receipt"]) {
        NSError *err = nil;
        BBStoreKitResult *r = bb_storekit_validate_receipt(&err);
        return @{ @"ok" : @(r.status == BBStoreKitStatusOK ? 1 : 0),
                  @"status" : @((long)r.status),
                  @"verified" : @(r.verified),
                  @"detail" : r.detail ?: @"",
                  @"hash" : r.receiptHash ?: @"" };
    }

    if ([op isEqualToString:@"show_config"]) {
        bb_config_show();
        return @{ @"ok" : @1, @"visible" : @(bb_config_is_visible()) };
    }

    if ([op isEqualToString:@"hide_config"]) {
        bb_config_hide();
        return @{ @"ok" : @1 };
    }

    if ([op isEqualToString:@"install_hook"]) {
        [rt installHooksIfAuthorized];
        return @{ @"ok" : @1, @"hook" : @((long)rt.hookState) };
    }

    if ([op isEqualToString:@"unhook"]) {
        bb_unhook_all();
        [rt updateHookState:BBHookStateEmpty];
        return @{ @"ok" : @1 };
    }

    if ([op isEqualToString:@"reset"]) {
        bb_keychain_remove(bb_keychain_open(@"BBTweak", @"token"), @"token_saved");
        [rt updateAuthState:BBAuthStateNotAuthorized];
        [rt updateHookState:BBHookStateNotAuthorized];
        return @{ @"ok" : @1 };
    }

    return @{ @"ok" : @0,
              @"error" : [NSString stringWithFormat:@"unknown op: %@", op] };
}

BOOL bb_xpc_start_default(NSString *serviceName)
{
    return bb_xpc_start(serviceName ?: BBXPCServiceName,
                        ^NSDictionary *(NSDictionary *req) {
        return bb_xpc_default_handler(req);
    });
}
