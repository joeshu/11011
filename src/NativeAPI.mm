// NativeAPI.mm —— 脚本 VM 可调用的 native 函数表（重建）
//
// 样本证据：这些名字全部是密文，解密后落在 __DATA：
//   http_send 0xe8511e / http_send_progress 0xe85150 / http_progress 0xe85171
//   http_progress_create 0xf0cca0 / async_cancel 0xe851be / async_error 0xe851d7
//   async_status 0xf0cd4e / async_result 0xf0cd82
//   apple_keychain_* 0xf20a60..0xf20dc0、apple_device_info 0xf20ce0
//   time_now 0xf20cfb / time_now_ms 0xf20d10 / apple_device_uptime 0xf20d40 /
//   apple_device_boot_time 0xf20d80
//   apple_plist_* 0xf17310..0xf17460、apple_fs_* 0xf1729f..0xf287a1
//   注册/装载函数：0x1dda4（http/async）、0x74ad90（plist/fs）、0x7a73f4（keychain/device）
//
// 参数约定与样本一致：ASCII 名称 + 定长参数向量，返回 shield 值。
// 类型不符 → shield::LanguageFailure（"invalid" / "optional is absent"），
// 参数不足 → LanguageFailure（"record schema mismatch" 同族）。

#import <Foundation/Foundation.h>
#import "include/BBInternal.h"
#include "include/ASValue.h"

using shield::Object;
using shield::Kind;

namespace {

struct NativeEntry {
    const char *name;
    int argc;
    std::function<std::shared_ptr<Object>(const std::vector<std::shared_ptr<Object>> &)> fn;
};

std::unordered_map<std::string, NativeEntry> &registry()
{
    static std::unordered_map<std::string, NativeEntry> r;
    return r;
}

std::shared_ptr<Object> strObj(NSString *s)
{
    return Object::makeString(s ? [s UTF8String] : "");
}

std::shared_ptr<Object> intObj(long long v)
{
    return Object::makeInt(v);
}

std::shared_ptr<Object> boolObj(BOOL b)
{
    auto o = Object::makeInt(b ? 1 : 0);
    o->kind = AS_KIND_BOOL;
    return o;
}

NSString *asNSString(const std::shared_ptr<Object> &o)
{
    if (!o) return nil;
    switch (o->kind) {
        case AS_KIND_STRING: return @(o->s.c_str());
        case AS_KIND_INT:    return [NSString stringWithFormat:@"%lld", o->i];
        case AS_KIND_REAL:   return [NSString stringWithFormat:@"%f", o->d];
        case AS_KIND_BYTES:  return [[NSString alloc] initWithBytes:o->bytes.data()
                                                            length:o->bytes.size()
                                                          encoding:NSUTF8StringEncoding];
        default: return nil;
    }
}

long long asInt(const std::shared_ptr<Object> &o, long long dflt = 0)
{
    if (!o) return dflt;
    return o->asInt();
}

// shield Object (map) → NSDictionary：把 config map 展平成 ObjC 字典
// 原样的 HTTP config 是一个 shield map，字段名见 Http.mm 头注释
id BBShieldObjectToObjC(const std::shared_ptr<Object> &o);

NSDictionary *BBShieldObjectToDict(const std::shared_ptr<Object> &o)
{
    if (!o || o->kind != AS_KIND_MAP) return @{};
    NSMutableDictionary *d = [NSMutableDictionary dictionary];
    for (auto &kv : o->map) {
        d[@(kv.first.c_str())] = BBShieldObjectToObjC(kv.second) ?: [NSNull null];
    }
    return d;
}

id BBShieldObjectToObjC(const std::shared_ptr<Object> &o)
{
    if (!o) return nil;
    switch (o->kind) {
        case AS_KIND_STRING: return @(o->s.c_str());
        case AS_KIND_INT:    return @(o->i);
        case AS_KIND_REAL:   return @(o->d);
        case AS_KIND_BOOL:   return @(o->i != 0);
        case AS_KIND_BYTES:  return [NSData dataWithBytes:o->bytes.data()
                                                   length:o->bytes.size()];
        case AS_KIND_MAP:    return BBShieldObjectToDict(o);
        case AS_KIND_ARRAY: {
            NSMutableArray *arr = [NSMutableArray array];
            for (auto &e : o->array) {
                id v = BBShieldObjectToObjC(e);
                if (v) [arr addObject:v];
            }
            return arr;
        }
        default: return nil;
    }
}

// Opaque handle registry：keychain/plist 的 open 返回 id handle，
// 但 shield Object 只能存 string/int，所以用 "prefix-seq" 做映射。
static NSMutableDictionary<NSString *, id> *gHandleTable;
static long long gHandleSeq = 1;

id BBLookupHandle(NSString *prefix, NSString *hid)
{
    if (hid == nil) return nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gHandleTable = [NSMutableDictionary dictionary]; });
    @synchronized(gHandleTable) {
        return gHandleTable[hid];
    }
}

static NSString *BBRegisterHandle(NSString *prefix, id handle)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{ gHandleTable = [NSMutableDictionary dictionary]; });
    NSString *hid = [NSString stringWithFormat:@"%@-%lld", prefix, gHandleSeq++];
    @synchronized(gHandleTable) { gHandleTable[hid] = handle; }
    return hid;
}

void add(const char *name, int argc,
         std::function<std::shared_ptr<Object>(const std::vector<std::shared_ptr<Object>> &)> fn)
{
    registry()[name] = NativeEntry{name, argc, std::move(fn)};
}

}  // namespace

extern "C" void bb_native_register_all(void)
{
    @autoreleasepool {
        // ---------------------------------------------------------- http（0x1dda4）
        // 原样的 config 是一个 shield map，字段包括 method/url/headers/query/body/
        // data/file/type/proxy/proxy_env/timeout_ms/max_request_bytes/max_response_bytes/
        // retry_max_attempts/retry_unsafe_methods/retry_transport_errors/retry_after/
        // retry_statuses/retry_base_delay_ms/retry_max_delay_ms/retry_jitter/
        // follow_redirects/cross_origin_redirects/redirect_unsafe_methods/redirect_origins/
        // download_file/download_resume 等（解码串 0xf0c6db..0xf0c8d0）
        add("http_request", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            // 参数 0 = config map → 转 NSDictionary → 构造 NSURLRequest
            NSDictionary *cfg = BBShieldObjectToDict(a[0]);
            id req = bb_http_request(cfg);
            return strObj([req description]);
        });
        add("http_send", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            // http_send(config) → 同步发送，返回 response body
            NSDictionary *cfg = BBShieldObjectToDict(a[0]);
            NSError *e = nil;
            id r = bb_http_send(cfg, &e);
            if (e) return strObj(e.localizedDescription);
            if ([r isKindOfClass:[NSData class]])
                return strObj([[NSString alloc] initWithData:r encoding:NSUTF8StringEncoding]);
            return strObj([r description]);
        });
        add("http_send_progress", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            // http_send_progress(config, progress) → 发送并回写进度
            NSDictionary *cfg = BBShieldObjectToDict(a[0]);
            id progress = a.size() > 1 ? BBShieldObjectToObjC(a[1]) : nil;
            NSError *e = nil;
            id r = bb_http_send_progress(cfg, progress, &e);
            if (e) return strObj(e.localizedDescription);
            if ([r isKindOfClass:[NSData class]])
                return strObj([[NSString alloc] initWithData:r encoding:NSUTF8StringEncoding]);
            return strObj([r description]);
        });
        add("http_progress_create", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj([bb_http_progress_create() description]);
        });
        add("~http_progress", 1, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj(0);
        });

        // ---------------------------------------------------------- async
        add("async_delay", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            double sec = a.empty() ? 0 : (a[0]->kind == AS_KIND_REAL ? a[0]->d
                                                                     : (double)a[0]->i);
            return strObj([bb_async_delay(sec) description]);
        });
        add("async_status", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return intObj(bb_async_status(asNSString(a[0])));
        });
        add("async_cancel", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_async_cancel(asNSString(a[0])));
        });
        add("async_result", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return strObj([bb_async_result(asNSString(a[0])) description]);
        });
        add("async_error", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return strObj([bb_async_error(asNSString(a[0])) description]);
        });

        // ---------------------------------------------------------- keychain（0x7a73f4）
        add("apple_keychain_open", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            id h = bb_keychain_open(asNSString(a[0]), asNSString(a[1]));
            return strObj(BBRegisterHandle(@"kc", h));
        });
        add("apple_keychain_get_string", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return strObj(bb_keychain_get_string(BBLookupHandle(@"kc", asNSString(a[0])),
                                                 asNSString(a[1])));
        });
        add("apple_keychain_get_bytes", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = bb_keychain_get_bytes(BBLookupHandle(@"kc", asNSString(a[0])),
                                               asNSString(a[1]));
            return strObj(d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil);
        });
        add("apple_keychain_contains", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_keychain_contains(BBLookupHandle(@"kc", asNSString(a[0])),
                                                 asNSString(a[1])));
        });
        add("apple_keychain_add_string", 4, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_keychain_add_string(BBLookupHandle(@"kc", asNSString(a[0])),
                                                  asNSString(a[1]), asNSString(a[2]),
                                                  (int)asInt(a[3])));
        });
        add("apple_keychain_add_bytes", 4, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = [asNSString(a[2]) dataUsingEncoding:NSUTF8StringEncoding];
            return boolObj(bb_keychain_add_bytes(BBLookupHandle(@"kc", asNSString(a[0])),
                                                  asNSString(a[1]), d, (int)asInt(a[3])));
        });
        add("apple_keychain_update_string", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_keychain_update_string(BBLookupHandle(@"kc", asNSString(a[0])),
                                                     asNSString(a[1]), asNSString(a[2])));
        });
        add("apple_keychain_update_bytes", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = [asNSString(a[2]) dataUsingEncoding:NSUTF8StringEncoding];
            return boolObj(bb_keychain_update_bytes(BBLookupHandle(@"kc", asNSString(a[0])),
                                                     asNSString(a[1]), d));
        });
        add("apple_keychain_set_string", 4, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_keychain_set_string(BBLookupHandle(@"kc", asNSString(a[0])),
                                                  asNSString(a[1]), asNSString(a[2]),
                                                  (int)asInt(a[3])));
        });
        add("apple_keychain_set_bytes", 4, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = [asNSString(a[2]) dataUsingEncoding:NSUTF8StringEncoding];
            return boolObj(bb_keychain_set_bytes(BBLookupHandle(@"kc", asNSString(a[0])),
                                                  asNSString(a[1]), d, (int)asInt(a[3])));
        });
        add("apple_keychain_remove", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_keychain_remove(BBLookupHandle(@"kc", asNSString(a[0])),
                                               asNSString(a[1])));
        });

        // ---------------------------------------------------------- plist（0x74ad90）
        add("apple_plist_open", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            id h = bb_plist_open(asNSString(a[0]), asInt(a[1]) != 0);
            return strObj(BBRegisterHandle(@"pl", h));
        });
        add("apple_plist_contains", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_plist_contains(BBLookupHandle(@"pl", asNSString(a[0])),
                                              asNSString(a[1])));
        });
        add("apple_plist_remove", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_plist_remove(BBLookupHandle(@"pl", asNSString(a[0])),
                                             asNSString(a[1])));
        });
        add("apple_plist_get_", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            id v = bb_plist_get(BBLookupHandle(@"pl", asNSString(a[0])),
                                 asNSString(a[1]), (int)asInt(a[2]));
            return strObj([v description]);
        });
        add("apple_plist_set_", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_plist_set(BBLookupHandle(@"pl", asNSString(a[0])),
                                         asNSString(a[1]), asNSString(a[2])));
        });

        // ---------------------------------------------------------- filesystem
        add("apple_fs_home", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj(bb_fs_home());
        });
        add("apple_fs_temp", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj(bb_fs_temp());
        });
        add("apple_fs_list", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSArray *items = bb_fs_list(asNSString(a[0]));
            return strObj([items componentsJoinedByString:@"\n"]);
        });
        add("apple_fs_exists", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_exists(asNSString(a[0])));
        });
        add("apple_fs_is_file", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_is_file(asNSString(a[0])));
        });
        add("apple_fs_is_directory", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_is_directory(asNSString(a[0])));
        });
        add("apple_fs_stat", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return strObj([[bb_fs_stat(asNSString(a[0])) description] copy]);
        });
        add("apple_fs_mkdir", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_mkdir(asNSString(a[0]), asInt(a[1]) != 0));
        });
        add("apple_fs_create_file", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_create_file(asNSString(a[0]), asInt(a[1]) != 0));
        });
        add("apple_fs_read", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = bb_fs_read(asNSString(a[0]), (long)asInt(a[1]),
                                   (long)asInt(a[2], -1));
            return strObj(d ? [[NSString alloc] initWithData:d encoding:NSUTF8StringEncoding] : nil);
        });
        add("apple_fs_write", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = [asNSString(a[1]) dataUsingEncoding:NSUTF8StringEncoding];
            return boolObj(bb_fs_write(asNSString(a[0]), d, (long)asInt(a[2])));
        });
        add("apple_fs_append", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            NSData *d = [asNSString(a[1]) dataUsingEncoding:NSUTF8StringEncoding];
            return boolObj(bb_fs_append(asNSString(a[0]), d));
        });
        add("apple_fs_copy", 3, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_copy(asNSString(a[0]), asNSString(a[1]), asInt(a[2]) != 0));
        });
        add("apple_fs_move", 2, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_move(asNSString(a[0]), asNSString(a[1])));
        });
        add("apple_fs_remove", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return boolObj(bb_fs_remove(asNSString(a[0])));
        });
        add("apple_fs_group", 1, [](const std::vector<std::shared_ptr<Object>> &a) {
            return strObj(bb_fs_group(asNSString(a[0])));
        });

        // ---------------------------------------------------------- device
        add("apple_device_info", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj([[bb_device_info() description] copy]);
        });
        add("apple_device_uptime", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj((long long)bb_device_uptime());
        });
        add("apple_device_boot_time", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj(bb_device_boot_time());
        });
        add("time_now", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj((long long)bb_time_now());
        });
        add("time_now_ms", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj(bb_time_now_ms());
        });
        add("process", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj([bb_process_info() description]);
        });
        add("processName", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return strObj(bb_process_name());
        });
        add("uptime", 0, [](const std::vector<std::shared_ptr<Object>> &) {
            return intObj((long long)bb_uptime());
        });
    }
}

// ------------------------------------------------------------------ 分发
namespace shield {

std::shared_ptr<Object> invoke(const std::string &name,
                               const std::vector<std::shared_ptr<Object>> &args)
{
    auto &r = registry();
    auto it = r.find(name);
    if (it == r.end()) throw LanguageFailure("no such native: " + name);
    if ((int)args.size() < it->second.argc) throw LanguageFailure("record schema mismatch");
    return it->second.fn(args);
}

}  // namespace shield
