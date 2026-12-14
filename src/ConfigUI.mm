// ConfigUI.mm —— 独立配置窗口：UITabBarController + 5 个 UINavigationController
//
// 对应原版符号：UIWindow / UINavigationController / UITabBarController /
//               UIWindowLevelNormal / NSOperationQueue
//
// 窗口策略（与宿主 App 完全解耦）：
//   · 自建 UIWindow，rootViewController = 自定义 UITabBarController
//   · windowLevel 抬到 UIWindowLevelNormal + 1，盖住宿主界面
//   · iOS 13+ 把 windowScene 指向当前 key window 的 scene，否则无法上屏
//   · makeKeyAndVisible 之后自己是 key window，原窗口在隐藏时恢复
//
// 5 个 tab：
//   ① 授权    机器码 / 授权状态 / 在线激活 / 重置 / 刷新收据（StoreKit 桥）
//   ② 应用规则 ret1..ret4 列表 + 当前 App 命中的规则
//   ③ Hook    状态机 / 重装 / 卸载
//   ④ 日志    环形缓冲实时快照
//   ⑤ 关于    版本 / 设备指纹 / StoreKit 实现 / 模块信息

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <objc/message.h>

#import "include/BBTweak.h"
#import "include/BBInternal.h"
#import "include/BBConfigUI.h"
#import "include/BBStoreKit.h"

// ============================================================ 日志环

static const NSUInteger kBBLogCapacity = 4096;
static NSMutableArray<NSString *> *gLogLines;
static NSLock *gLogLock;

static void BBLogInitIfNeeded(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        gLogLines = [NSMutableArray arrayWithCapacity:kBBLogCapacity];
        gLogLock  = [NSLock new];
    });
}

void bb_log_append(NSString *fmt, ...)
{
    if (fmt.length == 0) return;
    va_list ap;
    va_start(ap, fmt);
    NSString *msg = [[NSString alloc] initWithFormat:fmt arguments:ap];
    va_end(ap);

    NSDateFormatter *df = nil;
    df = [NSDateFormatter new];
    df.dateFormat = @"HH:mm:ss.SSS";
    NSString *line = [NSString stringWithFormat:@"[%@] %@", [df stringFromDate:[NSDate date]], msg];

    BBLogInitIfNeeded();
    [gLogLock lock];
    [gLogLines addObject:line];
    while (gLogLines.count > kBBLogCapacity) {
        [gLogLines removeObjectAtIndex:0];
    }
    [gLogLock unlock];
}

void bb_log_clear(void)
{
    BBLogInitIfNeeded();
    [gLogLock lock];
    [gLogLines removeAllObjects];
    [gLogLock unlock];
}

NSArray<NSString *> *bb_log_snapshot(void)
{
    BBLogInitIfNeeded();
    [gLogLock lock];
    NSArray *snap = [gLogLines copy];
    [gLogLock unlock];
    return snap;
}

NSUInteger bb_log_count(void)
{
    BBLogInitIfNeeded();
    [gLogLock lock];
    NSUInteger n = gLogLines.count;
    [gLogLock unlock];
    return n;
}

// ============================================================ 小工具

static NSString *BBAuthStateName(BBAuthState s)
{
    switch (s) {
        case BBAuthStateNotStarted:          return @"未开始";
        case BBAuthStateVerified:            return @"已授权";
        case BBAuthStateNotAuthorized:       return @"未授权";
        case BBAuthStateAuthorizationFailed: return @"授权失败";
        case BBAuthStateVersionNotSupported: return @"版本不支持";
        case BBAuthStateBuildNotSupported:   return @"构建不支持";
        case BBAuthStateBBVersionTooOld:     return @"BB 版本过旧";
        case BBAuthStateStartupError:        return @"启动错误";
    }
    return @"未知";
}

static NSString *BBHookStateName(BBHookState s)
{
    switch (s) {
        case BBHookStateEmpty:           return @"无 hook";
        case BBHookStatePending:         return @"等待中";
        case BBHookStateUnchanged:       return @"未变化";
        case BBHookStateInstalled:       return @"已安装";
        case BBHookStateIncomplete:      return @"安装不完整";
        case BBHookStateRestartRequired: return @"需重启";
        case BBHookStateNotAuthorized:   return @"未授权";
        case BBHookStateFailed:          return @"失败";
        case BBHookStateBridgeError:     return @"桥接错误";
    }
    return @"未知";
}

static UIViewController *BBHostViewController(void)
{
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        UIWindowScene *ws = (UIWindowScene *)scene;
        for (UIWindow *w in ws.windows) {
            if (w.isKeyWindow) return w.rootViewController;
        }
    }
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    UIWindow *kw = [UIApplication sharedApplication].keyWindow;
#pragma clang diagnostic pop
    return kw.rootViewController;
}

static UIWindowScene *BBCurrentWindowScene(void)
{
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        if (scene.activationState == UISceneActivationStateForegroundActive) {
            return (UIWindowScene *)scene;
        }
    }
    for (UIScene *scene in [UIApplication sharedApplication].connectedScenes) {
        if ([scene isKindOfClass:[UIWindowScene class]]) return (UIWindowScene *)scene;
    }
    return nil;
}

// 复制到剪贴板
static void BBCopyToPasteboard(NSString *s)
{
    if (s.length == 0) return;
    [UIPasteboard generalPasteboard].string = s;
}

// ============================================================ ① 授权 tab

@interface BBAuthViewController : UITableViewController
@end

@implementation BBAuthViewController {
    NSArray<NSString *> *_rows;
}

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        self.title = @"授权";
        self.tabBarItem = [[UITabBarItem alloc]
            initWithTitle:@"授权"
                    image:[UIImage systemImageNamed:@"checkmark.shield"]
                      tag:0];
    }
    return self;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.navigationItem.rightBarButtonItem =
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh
                                                      target:self
                                                      action:@selector(refresh)];
    [self reload];
}

- (void)reload
{
    BBRuntime *rt = [BBRuntime shared];
    NSString *code = rt.machineCode ?: bb_machine_code();
    _rows = @[
        [NSString stringWithFormat:@"机器码：%@", code.length ? code : @"（空）"],
        [NSString stringWithFormat:@"显示格式：%@", bb_machine_code_display() ?: @"-"],
        [NSString stringWithFormat:@"授权状态：%@", BBAuthStateName(rt.authState)],
        [NSString stringWithFormat:@"Hook 状态：%@", BBHookStateName(rt.hookState)],
        [NSString stringWithFormat:@"StoreKit 实现：%@", bb_storekit_impl()],
        @"— 操作 —",
        @"复制机器码",
        @"在线激活（verify_http_）",
        @"刷新收据（StoreKit）",
        @"查看当前权益",
        @"重置授权（token_saved）",
    ];
    [self.tableView reloadData];
}

- (void)refresh
{
    [self reload];
    [self.tableView.refreshControl endRefreshing];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { (void)tv; return 1; }
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s
{
    (void)tv; (void)s;
    return (NSInteger)_rows.count;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip
{
    static NSString *cid = @"bb.auth.cell";
    UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:cid];
    if (c == nil) {
        c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                   reuseIdentifier:cid];
    }
    NSString *text = _rows[(NSUInteger)ip.row];
    c.textLabel.text = text;
    c.textLabel.numberOfLines = 0;
    c.textLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];

    BOOL actionable = ![text hasPrefix:@"—"] &&
                      ![text hasPrefix:@"机器码"] &&
                      ![text hasPrefix:@"显示格式"] &&
                      ![text hasPrefix:@"授权状态"] &&
                      ![text hasPrefix:@"Hook 状态"] &&
                      ![text hasPrefix:@"StoreKit"];
    c.selectionStyle = actionable ? UITableViewCellSelectionStyleDefault
                                  : UITableViewCellSelectionStyleNone;
    c.accessoryType = actionable ? UITableViewCellAccessoryDisclosureIndicator
                                 : UITableViewCellAccessoryNone;
    return c;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip
{
    [tv deselectRowAtIndexPath:ip animated:YES];
    NSString *text = _rows[(NSUInteger)ip.row];
    BBRuntime *rt = [BBRuntime shared];
    NSString *code = rt.machineCode ?: bb_machine_code();

    if ([text isEqualToString:@"复制机器码"]) {
        BBCopyToPasteboard(code);
        bb_log_append(@"[UI] 已复制机器码 %@", code);
        return;
    }
    if ([text hasPrefix:@"在线激活"]) {
        bb_log_append(@"[UI] 手动触发在线激活 code=%@", code);
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            NSDictionary *r = bb_verify_with_backend(code, NULL);
            bb_log_append(@"[UI] 在线激活返回 %@", r);
            dispatch_async(dispatch_get_main_queue(), ^{
                [rt updateAuthState:[r[@"state"] isEqualToString:@"verified"]
                                        ? BBAuthStateVerified : BBAuthStateNotAuthorized];
                if ([r[@"state"] isEqualToString:@"verified"]) {
                    [rt installHooksIfAuthorized];
                }
                [self reload];
            });
        });
        return;
    }
    if ([text hasPrefix:@"刷新收据"]) {
        dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
            NSError *err = nil;
            BBStoreKitResult *r = bb_storekit_validate_receipt(&err);
            bb_log_append(@"[UI] 收据校验 status=%d verified=%d detail=%@ hash=%@",
                          (int)r.status, (int)r.verified, r.detail, r.receiptHash);
            BOOL ok = (r.status == BBStoreKitStatusOK);
            dispatch_async(dispatch_get_main_queue(), ^{
                if (ok) {
                    [rt updateAuthState:BBAuthStateVerified];
                    [rt installHooksIfAuthorized];
                }
                [self reload];
                UIAlertController *ac = [UIAlertController
                    alertControllerWithTitle:ok ? @"收据有效" : @"收据不可用"
                                     message:r.detail ?: @""
                              preferredStyle:UIAlertControllerStyleAlert];
                [ac addAction:[UIAlertAction actionWithTitle:@"好"
                                                       style:UIAlertActionStyleCancel
                                                     handler:nil]];
                [self presentViewController:ac animated:YES completion:nil];
            });
        });
        return;
    }
    if ([text hasPrefix:@"查看当前权益"]) {
        NSError *err = nil;
        NSArray<BBStoreKitTransaction *> *ents = bb_storekit_current_entitlements(&err);
        NSMutableString *m = [NSMutableString string];
        for (BBStoreKitTransaction *t in ents) {
            [m appendFormat:@"%@  %@  过期:%@\n", t.productId, t.transactionId,
                            t.expiresDate ?: @"永久"];
        }
        if (m.length == 0) [m appendString:@"（无有效权益）"];
        bb_log_append(@"[UI] 权益 %lu 条", (unsigned long)ents.count);
        UIAlertController *ac = [UIAlertController
            alertControllerWithTitle:[NSString stringWithFormat:@"权益 %lu 条",
                                      (unsigned long)ents.count]
                             message:m
                      preferredStyle:UIAlertControllerStyleAlert];
        [ac addAction:[UIAlertAction actionWithTitle:@"好"
                                               style:UIAlertActionStyleCancel handler:nil]];
        [self presentViewController:ac animated:YES completion:nil];
        return;
    }
    if ([text hasPrefix:@"重置授权"]) {
        bb_keychain_remove(bb_keychain_open(@"BBTweak", @"token"), @"token_saved");
        [rt updateAuthState:BBAuthStateNotAuthorized];
        [rt updateHookState:BBHookStateNotAuthorized];
        bb_log_append(@"[UI] 已清除 token_saved");
        [self reload];
        return;
    }
}

@end

// ============================================================ ② 应用规则 tab

@interface BBRulesViewController : UITableViewController
@end

@implementation BBRulesViewController

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        self.title = @"应用规则";
        self.tabBarItem = [[UITabBarItem alloc]
            initWithTitle:@"规则"
                    image:[UIImage systemImageNamed:@"list.bullet.rectangle"]
                      tag:1];
    }
    return self;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.navigationItem.rightBarButtonItem =
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemRefresh
                                                      target:self
                                                      action:@selector(dump)];
}

- (void)dump
{
    [self.tableView reloadData];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { (void)tv; return 2; }

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? @"当前进程" : @"规则表（bb_select_app_rules）";
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? 2 : 6;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip
{
    static NSString *cid = @"bb.rules.cell";
    UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:cid];
    if (c == nil) {
        c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                   reuseIdentifier:cid];
    }
    c.textLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];
    c.accessoryType = UITableViewCellAccessoryNone;
    c.selectionStyle = UITableViewCellSelectionStyleNone;

    NSString *bid = [[NSBundle mainBundle] bundleIdentifier] ?: @"(nil)";

    if (ip.section == 0) {
        if (ip.row == 0) {
            c.textLabel.text = [NSString stringWithFormat:@"bundle: %@", bid];
        } else {
            int special = bb_select_special_case(bid);
            id rules = bb_select_app_rules(bid);
            c.textLabel.text = [NSString stringWithFormat:@"命中规则: %@  special=%d",
                                rules ? [rules description] : @"（无）", special];
        }
        return c;
    }

    // 规则表：ret1..ret4 + 特殊用例 + 全部
    static const char *names[] = { "ret1", "ret2", "ret3", "ret4", "special", "all" };
    NSString *key = @(names[ip.row]);
    c.textLabel.text = [NSString stringWithFormat:@"%@", key];
    c.detailTextLabel.text = @"（由 discovery_http_ 下发，离线时为空）";
    return c;
}

@end

// ============================================================ ③ Hook tab

@interface BBHookViewController : UITableViewController
@end

@implementation BBHookViewController

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        self.title = @"Hook";
        self.tabBarItem = [[UITabBarItem alloc]
            initWithTitle:@"Hook"
                    image:[UIImage systemImageNamed:@"link"]
                      tag:2];
    }
    return self;
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { (void)tv; return 2; }

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? @"状态" : @"操作";
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? 2 : 3;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip
{
    static NSString *cid = @"bb.hook.cell";
    UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:cid];
    if (c == nil) {
        c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle
                                   reuseIdentifier:cid];
    }
    BBRuntime *rt = [BBRuntime shared];
    c.textLabel.font = [UIFont monospacedSystemFontOfSize:12 weight:UIFontWeightRegular];

    if (ip.section == 0) {
        c.textLabel.text = ip.row == 0
            ? [NSString stringWithFormat:@"hookState: %@", BBHookStateName(rt.hookState)]
            : [NSString stringWithFormat:@"authState: %@", BBAuthStateName(rt.authState)];
        c.selectionStyle = UITableViewCellSelectionStyleNone;
        c.accessoryType = UITableViewCellAccessoryNone;
        return c;
    }
    NSArray *ops = @[ @"重装 hook", @"卸载全部 hook", @"强制装 hook（跳过授权检查）" ];
    c.textLabel.text = ops[(NSUInteger)ip.row];
    c.selectionStyle = UITableViewCellSelectionStyleDefault;
    c.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
    return c;
}

- (void)tableView:(UITableView *)tv didSelectRowAtIndexPath:(NSIndexPath *)ip
{
    [tv deselectRowAtIndexPath:ip animated:YES];
    if (ip.section != 1) return;
    BBRuntime *rt = [BBRuntime shared];

    if (ip.row == 1) {
        bb_unhook_all();
        [rt updateHookState:BBHookStateEmpty];
        bb_log_append(@"[UI] 已卸载全部 hook");
    } else if (ip.row == 0) {
        bb_unhook_all();
        [rt installHooksIfAuthorized];
        bb_log_append(@"[UI] 重装 hook，结果 %@", BBHookStateName(rt.hookState));
    } else {
        [rt updateAuthState:BBAuthStateVerified];
        [rt installHooksIfAuthorized];
        bb_log_append(@"[UI] 强制装 hook（未授权绕过），结果 %@",
                      BBHookStateName(rt.hookState));
    }
    [tv reloadData];
}

@end

// ============================================================ ④ 日志 tab

@interface BBLogViewController : UITableViewController
@end

@implementation BBLogViewController {
    NSArray<NSString *> *_lines;
    NSTimer *_timer;
}

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStylePlain])) {
        self.title = @"日志";
        self.tabBarItem = [[UITabBarItem alloc]
            initWithTitle:@"日志"
                    image:[UIImage systemImageNamed:@"text.alignleft"]
                      tag:3];
    }
    return self;
}

- (void)viewDidLoad
{
    [super viewDidLoad];
    self.navigationItem.rightBarButtonItems = @[
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemTrash
                                                      target:self
                                                      action:@selector(clear)],
        [[UIBarButtonItem alloc] initWithBarButtonSystemItem:UIBarButtonSystemItemAction
                                                      target:self
                                                      action:@selector(share)],
    ];
    [self reload];
}

- (void)viewWillAppear:(BOOL)animated
{
    [super viewWillAppear:animated];
    // 原样本用 NSOperationQueue 做刷新调度；这里用主线程 Timer 等价（同一 runloop）
    _timer = [NSTimer scheduledTimerWithTimeInterval:1.0
                                             repeats:YES
                                               block:^(NSTimer *t) {
        (void)t;
        [self reload];
    }];
}

- (void)viewWillDisappear:(BOOL)animated
{
    [super viewWillDisappear:animated];
    [_timer invalidate];
    _timer = nil;
}

- (void)reload
{
    NSArray *snap = bb_log_snapshot();
    if (snap.count == _lines.count &&
        (snap.count == 0 || [snap.lastObject isEqualToString:_lines.lastObject])) {
        return;
    }
    BOOL atBottom = NO;
    if (_lines.count > 0 && self.tableView.contentOffset.y +
        self.tableView.bounds.size.height >= self.tableView.contentSize.height - 40) {
        atBottom = YES;
    }
    _lines = snap;
    [self.tableView reloadData];
    if (atBottom && _lines.count > 0) {
        NSIndexPath *last = [NSIndexPath indexPathForRow:(NSInteger)_lines.count - 1
                                              inSection:0];
        [self.tableView scrollToRowAtIndexPath:last
                              atScrollPosition:UITableViewScrollPositionBottom
                                      animated:NO];
    }
}

- (void)clear
{
    bb_log_clear();
    _lines = @[];
    [self.tableView reloadData];
}

- (void)share
{
    NSString *all = [bb_log_snapshot() componentsJoinedByString:@"\n"];
    UIActivityViewController *ac =
        [[UIActivityViewController alloc] initWithActivityItems:@[ all ?: @"" ]
                                         applicationActivities:nil];
    [self presentViewController:ac animated:YES completion:nil];
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { (void)tv; return 1; }
- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s
{
    (void)tv; (void)s;
    return (NSInteger)_lines.count;
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip
{
    static NSString *cid = @"bb.log.cell";
    UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:cid];
    if (c == nil) {
        c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleDefault
                                   reuseIdentifier:cid];
    }
    c.textLabel.text = _lines[(NSUInteger)ip.row];
    c.textLabel.font = [UIFont monospacedSystemFontOfSize:10 weight:UIFontWeightRegular];
    c.textLabel.numberOfLines = 0;
    c.selectionStyle = UITableViewCellSelectionStyleNone;
    return c;
}

@end

// ============================================================ ⑤ 关于 tab

@interface BBAboutViewController : UITableViewController
@end

@implementation BBAboutViewController

- (instancetype)init
{
    if ((self = [super initWithStyle:UITableViewStyleInsetGrouped])) {
        self.title = @"关于";
        self.tabBarItem = [[UITabBarItem alloc]
            initWithTitle:@"关于"
                    image:[UIImage systemImageNamed:@"info.circle"]
                      tag:4];
    }
    return self;
}

- (NSInteger)numberOfSectionsInTableView:(UITableView *)tv { (void)tv; return 3; }

- (NSString *)tableView:(UITableView *)tv titleForHeaderInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? @"模块" : (s == 1 ? @"设备指纹" : @"收据");
}

- (NSInteger)tableView:(UITableView *)tv numberOfRowsInSection:(NSInteger)s
{
    (void)tv;
    return s == 0 ? 5 : (s == 1 ? 10 : 3);
}

- (UITableViewCell *)tableView:(UITableView *)tv cellForRowAtIndexPath:(NSIndexPath *)ip
{
    static NSString *cid = @"bb.about.cell";
    UITableViewCell *c = [tv dequeueReusableCellWithIdentifier:cid];
    if (c == nil) {
        c = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleValue1
                                   reuseIdentifier:cid];
    }
    c.textLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    c.detailTextLabel.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    c.selectionStyle = UITableViewCellSelectionStyleNone;
    c.accessoryType = UITableViewCellAccessoryNone;
    c.textLabel.text = @"";
    c.detailTextLabel.text = @"";

    if (ip.section == 0) {
        NSArray *k = @[ @"名称", @"版本", @"签名", @"模块 key", @"StoreKit" ];
        NSArray *v = @[ @"BBTweak", @"2.2.1", @"ASR1",
                        @"j4c9887df5817eedbefd57d0c98837e77", bb_storekit_impl() ];
        c.textLabel.text = k[(NSUInteger)ip.row];
        c.detailTextLabel.text = v[(NSUInteger)ip.row];
        return c;
    }

    if (ip.section == 1) {
        NSDictionary *info = bb_device_info();
        NSArray *order = @[ @"hw.machine", @"model", @"os_name", @"os_version", @"os_build",
                            @"memory_bytes", @"cpu_count", @"active_cpu_count",
                            @"is_simulator", @"boot_time_unix" ];
        NSString *k = order[(NSUInteger)ip.row];
        id v = info[k];
        c.textLabel.text = k;
        c.detailTextLabel.text = [NSString stringWithFormat:@"%@", v ?: @"-"];
        return c;
    }

    NSArray *k = @[ @"appStoreReceiptURL", @"收据实现", @"根证书" ];
    NSURL *u = [[NSBundle mainBundle] appStoreReceiptURL];
    NSString *v0 = u ? (u.path.lastPathComponent ?: @"存在") : @"无";
    c.textLabel.text = k[(NSUInteger)ip.row];
    if (ip.row == 0) c.detailTextLabel.text = v0;
    else if (ip.row == 1) c.detailTextLabel.text = bb_storekit_impl();
    else c.detailTextLabel.text = @"未注入";
    return c;
}

@end

// ============================================================ TabBar 容器

@interface BBConfigTabBarController : UITabBarController
@end

@implementation BBConfigTabBarController

- (void)viewDidLoad
{
    [super viewDidLoad];

    NSArray<UIViewController *> *vcs = @[
        [[UINavigationController alloc] initWithRootViewController:[BBAuthViewController new]],
        [[UINavigationController alloc] initWithRootViewController:[BBRulesViewController new]],
        [[UINavigationController alloc] initWithRootViewController:[BBHookViewController new]],
        [[UINavigationController alloc] initWithRootViewController:[BBLogViewController new]],
        [[UINavigationController alloc] initWithRootViewController:[BBAboutViewController new]],
    ];
    self.viewControllers = vcs;
    self.selectedIndex = 0;

    // 关掉透明，避免 TabBar 叠字
    if (@available(iOS 13.0, *)) {
        UITabBarAppearance *ap = [UITabBarAppearance new];
        [ap configureWithDefaultBackground];
        self.tabBar.standardAppearance = ap;
        if (@available(iOS 15.0, *)) {
            self.tabBar.scrollEdgeAppearance = ap;
        }
    }
}

@end

// ============================================================ 窗口管理

static UIWindow *gConfigWindow;
static UIWindow *gPrevKeyWindow;
static BOOL gShakeEnabled = YES;

void bb_config_set_shake_enabled(BOOL enabled) { gShakeEnabled = enabled; }
BOOL bb_config_shake_enabled(void) { return gShakeEnabled; }
BOOL bb_config_is_visible(void) { return gConfigWindow != nil && !gConfigWindow.hidden; }

void bb_config_show(void)
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ bb_config_show(); });
        return;
    }
    if (gConfigWindow != nil && !gConfigWindow.hidden) {
        [gConfigWindow makeKeyAndVisible];
        return;
    }

    CGRect screen = [UIScreen mainScreen].bounds;
    gConfigWindow = [[UIWindow alloc] initWithFrame:screen];
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
    gPrevKeyWindow = [UIApplication sharedApplication].keyWindow;
#pragma clang diagnostic pop

    if (@available(iOS 13.0, *)) {
        UIWindowScene *ws = BBCurrentWindowScene();
        if (ws) gConfigWindow.windowScene = ws;
    }

    gConfigWindow.rootViewController = [BBConfigTabBarController new];
    // 抬高层级，盖住宿主界面（原版用 _UIWindowLevelNormal 作基准）
    gConfigWindow.windowLevel = UIWindowLevelNormal + 1.0;
    gConfigWindow.backgroundColor = [UIColor systemBackgroundColor];
    [gConfigWindow makeKeyAndVisible];

    bb_log_append(@"[UI] 配置窗口已打开（windowLevel=%.0f）", gConfigWindow.windowLevel);
}

void bb_config_hide(void)
{
    if (![NSThread isMainThread]) {
        dispatch_async(dispatch_get_main_queue(), ^{ bb_config_hide(); });
        return;
    }
    if (gConfigWindow == nil) return;
    gConfigWindow.hidden = YES;
    gConfigWindow.rootViewController = nil;
    gConfigWindow = nil;
    if (gPrevKeyWindow) {
        [gPrevKeyWindow makeKeyWindow];
        gPrevKeyWindow = nil;
    }
    bb_log_append(@"[UI] 配置窗口已关闭");
}

// ============================================================ 摇一摇触发
// UIWindow 是宿主 App 的类，没法子类化；直接替换它的 -motionEnded:withEvent:，
// 摇一摇时弹配置窗口，其余情况回落原实现。

static IMP gOrigMotionEnded = NULL;

static void BBShakeMotionEnded(UIWindow *self, SEL _cmd,
                               UIEventSubtype subtype, UIEvent *event)
{
    if (subtype == UIEventSubtypeMotionShake && bb_config_shake_enabled()) {
        bb_log_append(@"[UI] 摇一摇触发配置窗口");
        bb_config_show();
        return;
    }
    if (gOrigMotionEnded) {
        ((void (*)(id, SEL, UIEventSubtype, UIEvent *))gOrigMotionEnded)(self, _cmd,
                                                                        subtype, event);
    }
}

void bb_config_install_gestures(void)
{
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        Method m = class_getInstanceMethod([UIWindow class],
                                           @selector(motionEnded:withEvent:));
        if (m == NULL) {
            bb_log_append(@"[UI] UIWindow 没有 motionEnded:withEvent:，摇一摇不可用");
            return;
        }
        gOrigMotionEnded = method_setImplementation(m, (IMP)BBShakeMotionEnded);
        bb_log_append(@"[UI] 摇一摇已挂载（原 IMP=%p）", gOrigMotionEnded);
    });
}
