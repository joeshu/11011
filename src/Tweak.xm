// Tweak.xm —— 构造入口（重建）
//
// 样本证据：
//   __TEXT,__init_offsets @0xd62c68 = { 0x00b523f8, 0x00c2dc74 }
//   —— 两个 C++ 静态构造函数，早于任何 ObjC 消息，负责：
//      ① 解密 __DATA 里的常量（0x5eec / 0xc2dc74 等展开式解密块）；
//      ② 建立 shield 模块表、注册 native 函数（NativeAPI.mm，表 0x7a73f4/0x74ad90/0x1dda4）；
//      ③ 注册 dyld add_image 回调（反注入，_dyld_register_func_for_add_image ×6）；
//      ④ 采一次设备指纹（apple_device_info），供机器码使用。
//
// 顺序与样本一致：静态构造 → dyld 回调 → UI 手势 → 启动授权 → 轮询 keepalive。
// 原样本在 UIWindowDidBecomeKeyNotification 之后才挂长按手势，这里同样处理。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import "include/BBTweak.h"
#import "include/BBInternal.h"
#import "include/BBConfigUI.h"
#import "include/BBXPC.h"

%ctor {
    @autoreleasepool {
        // ① 静态构造（= __init_offsets 两项）
        bb_runtime_init();
        bb_native_register_all();

        // ② 反注入回调
        bb_install_image_watchdog();

        // ③ UI + 授权（主线程）
        dispatch_async(dispatch_get_main_queue(), ^{
            bb_install_ui();
            bb_config_install_gestures();      // 摇一摇 → 配置窗口
            [[BBRuntime shared] startup];

            // ④ 跨进程控制通道（libxpc 优先，CFMessagePort 兜底）
            //    原版用 Mach MIG（_NDR_record）与外部进程对话，这里是同层替代。
            bb_xpc_start_default(nil);

            // ⑤ 轮询：远程激活/吊销后无需重装即可生效（verify_http_ / discovery_http_）
            bb_activation_keepalive(300.0);

            bb_log_append(@"[boot] BBTweak 2.2.1 up, xpc=%@, storekit=%@",
                          bb_xpc_channel(), @"see BBStoreKit");
        });
    }
}
