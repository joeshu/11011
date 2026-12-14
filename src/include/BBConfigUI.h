// BBConfigUI.h —— 独立配置窗口（UITabBarController + UINavigationController）
//
// 原样本证据（符号表）：
//   _OBJC_CLASS_$_UIWindow                自建 UIWindow（不挂宿主 window）
//   _OBJC_CLASS_$_UINavigationController
//   _OBJC_CLASS_$_UITabBarController
//   _UIWindowLevelNormal                  以 Normal 为基准抬高层级
//   _OBJC_CLASS_$_NSOperationQueue        界面数据刷新走 NSOperationQueue
//
// 即原版有一个完整的、带 TabBar 的配置界面，而不是只有一个 UIAlertController。
// 本文件复现该界面：5 个 tab（授权 / 应用规则 / Hook / 日志 / 关于）。
#pragma once
#import <Foundation/Foundation.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

// ---- 显示 / 关闭配置窗口（主线程调用；重复调用是幂等的）
void bb_config_show(void);
void bb_config_hide(void);
BOOL bb_config_is_visible(void);

// ---- 摇一摇开关（默认开）
void bb_config_set_shake_enabled(BOOL enabled);
BOOL bb_config_shake_enabled(void);

// ---- 安装触发手势（替换 UIWindow -motionEnded:withEvent:，幂等）
void bb_config_install_gestures(void);

// ---------------------------------------------------------------- 日志环
// 配置界面的「日志」tab 读这里；其它模块可以往这写。
// 固定容量环形缓冲（4096 行），超出覆盖最旧的。
void bb_log_append(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
void bb_log_clear(void);
// 返回快照（按时间正序，最新在末尾）
NSArray<NSString *> *bb_log_snapshot(void);
NSUInteger bb_log_count(void);

#ifdef __cplusplus
}
#endif
