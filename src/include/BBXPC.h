// BBXPC.h —— 跨进程控制通道（XPC / CFMessagePort 双实现）
//
// 原样本证据：
//   _NDR_record    Mach MIG 调用的 stub（MIG 生成的 <serv>/<serv>_server.c 会引用它），
//                  说明原版有 Mach 端口通信，用来和外部进程（配置工具 / 守护进程）对话。
//
// 本实现给两条通道，运行时自动选可用的那条：
//   ① libxpc（xpc_connection_create_mach_service）—— 与 MIG 同层的现代接口，
//      符号在 /usr/lib/system/libxpc.dylib，iOS 上是私有库，因此用 dlopen/dlsym 取，
//      取不到就自动降级，不影响 dylib 加载。
//   ② CFMessagePort —— 公开 API，越狱环境可用，作为兜底。
//
// 两端都用同一套 JSON 协议，服务名默认 com.bbtweak.runtime.xpc。
#pragma once
#import <Foundation/Foundation.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---------------------------------------------------------------- 服务端（本进程监听）
// 启动监听。返回 YES = 至少一条通道起来了。
// handler 在后台队列里被调用，入参是请求 JSON 字典，返回响应 JSON 字典（不可返回 nil）。
typedef NSDictionary * (^BBXPCHandler)(NSDictionary *request);

BOOL bb_xpc_start(NSString *serviceName, BBXPCHandler handler);
void bb_xpc_stop(void);
BOOL bb_xpc_is_running(void);

// 当前实际在用的通道："xpc" / "cfmessageport" / "none"
NSString *bb_xpc_channel(void);

// ---------------------------------------------------------------- 客户端（访问别的进程）
// 发一条请求并等回复（同步，带超时）。失败返回 nil。
NSDictionary *bb_xpc_call(NSString *serviceName, NSDictionary *request,
                          NSTimeInterval timeout);

// ---------------------------------------------------------------- 内置处理函数
// 本 tweak 自带的 op 分发（install_default 后会自动挂到上面 start 的 handler 上）
// 支持的 op：
//   ping / status / machine_code / verify / rules / log / show_config / hide_config
//   install_hook / unhook / entitlements
NSDictionary *bb_xpc_default_handler(NSDictionary *request);

// 用默认 handler 启动监听（serviceName 传 nil 用默认名）
BOOL bb_xpc_start_default(NSString *serviceName);

// 默认服务名
extern NSString *const BBXPCServiceName;          // com.bbtweak.runtime.xpc
extern NSString *const BBXPCServiceNameCF;        // com.bbtweak.runtime.cfport

#ifdef __cplusplus
}
#endif
