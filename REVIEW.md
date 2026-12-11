# 源码审核报告（src/ 全量）

审核对象：`D:\teng\bbtweak221\src`（Theos 重建工程，16 个编译单元）
审核时间：本轮
审核目标：**能不能真编过** + **与原插件差在哪**

---

## 0. 审核手段（可复跑）

| 工具 | 作用 | 当前结果 |
|---|---|---|
| [tools/clang_check.py](tools/clang_check.py) | **真实 clang**（`D:\llvm\llvm-mingw-20261117-ucrt-x86_64\bin\clang.exe`，clang 23.1.6）+ [tools/mocksdk](tools/mocksdk) 假 SDK：语法 / 类型 / ARC / blocks / 代码生成 | **16/16 文件，0 错误 0 警告，`--object` 产出 16 个 `.o`** |
| [tools/selfcheck.py](tools/selfcheck.py) | 静态硬错误：ObjC 语法出现在 `.cpp`、括号/`@end` 配平、`#import` 目标存在、`bb_*` 声明↔实现、头文件方法↔实现、重复定义 | **0 条硬错误** |
| [tools/makefile_check.py](tools/makefile_check.py) | `BBTweak_FILES` 与 `src/` 实际文件一致性（漏编/幽灵条目） | **一致（16/16）** |
| [tools/token_parity_test.py](tools/token_parity_test.py) | 客户端 `bb_verify_token()` 与服务端 `issue_token()` 的**逐字节算法一致性**（500 组随机 nonce，含篡改/换码/换 App/过期） | **500/500 通过** |
| [server/license_server.py](server/license_server.py) `--selftest` | 服务端签名/过期/篡改 | 通过 |
| 真实 HTTP 端到端 | `/v1/verify → /admin/activate → /v1/verify → /v1/discovery → /admin/revoke` | 通过（见 REPORT 5.4） |

clang 检查跑法：

```powershell
python -X utf8 tools\clang_check.py            # 语法/类型/ARC（-fsyntax-only）
python -X utf8 tools\clang_check.py --object   # 再往后一步：真出 .o（代码生成）
```

> 假 SDK 只提供**声明**（Foundation/UIKit/Security/libz/mach/dyld 等），用来替代缺失的 Apple SDK：
> 它不验证 ABI 与运行时行为，但会跑完整的词法/语法/语义/ARC/代码生成。
> 检查器本身做过负向自测：人为塞一行语法错误 → 必须报错（已验证会抓到）。

**仍然做不到的**：`arm64-apple-ios` 三元的真机构建（需要 macOS + Xcode SDK + Theos）。
本机 clang 只有 Windows/Linux 后端可用，iOS 目标的三元组会因为缺 libSystem/c++ 的 Apple 版本头而中断。

---

## 1. 修掉的硬错误（原本一定编不过 / 一定跑错）

| # | 文件 | 问题 | 后果 | 修法 |
|---|---|---|---|---|
| 1 | `ShieldRuntime.cpp` | 含 `@implementation`/`@autoreleasepool` 等 ObjC 语法却是 `.cpp` | clang 直接报错（`expected identifier`） | 改名 `ShieldRuntime.mm` |
| 2 | `NativeAPI.cpp` | `#import <Foundation/Foundation.h>` + `NSLog` | 同上 | 改名 `NativeAPI.mm` |
| 3 | `HookEngine.cpp` | `@synchronized`、`NSStringFromClass` | 同上 | 改名 `HookEngine.mm` |
| 4 | 全局 | `ASValue.cpp` 被别的文件 `#import` 当实现体，且反过来 include ObjC 头 | 重复定义风险 + `.cpp` 编不过 | 拆出 `include/ASValue.h`（纯 C++），`ASValue.cpp` 只放实现 |
| 5 | `ASShield.mm` | `_shieldValue` 用 `shield::Object*`，但 ABI 是 `^{as_value=}`（ivar 指针、instanceSize 16） | 语义与 ABI 都不符 | 新增 **16 字节 POD `as_value`**（`static_assert(sizeof==16)`），ObjC 层只做拷贝/释放 |
| 6 | `AppRules.mm` | 调用了未定义的 `BBShieldValueIsArray` / `BBShieldValueAsArray` | 链接期 undefined symbol | 改为 `BBModuleMemberIsArray()` + `bb_shield_module_member()` |
| 7 | `BBInternal.h` | hook 引擎 5 个函数声明在 `extern "C"` **外面**，定义是 `extern "C"` | C/C++ 链接不匹配（undefined） | 声明移进 `extern "C"`；`bool`↔`BOOL` 对齐 |
| 8 | `Activation.mm` | base64url 只把 `-`→`+`，没处理 `_`→`/`，也没补 `=` 填充 | **token 里含 `_` 时校验必然失败**（parity 测试第 12 组抓到） | 新增 `BBBase64URLDecode()` 三步（`-`/`_`/填充） |
| 9 | `Plist.mm` | `stringByAppendingPathComponent: [name hasSuffix:...] ? ... : ...` 把三元直接塞进参数；`writable` 参数没生效 | 可读性差、逻辑错（永远可写） | 重写为 `file`/`dir` 两步 + `bb_plist_flush()` 统一判 `writable` |
| 10 | `Http.mm` | `if (req.valueForHTTPHeaderField == nil)` 是无意义的属性访问；`bb_http_download_resume` 声明了没实现 | 编译错误 + 缺实现 | 改成 `[req valueForHTTPHeaderField:@"content-type"] == nil`；补断点续传实现 |
| 11 | `Device.mm` | `#if TARGET_OS_SIMULATOR` 缺 `TargetConditionals.h`；`boot_time` 用 `now-uptime` 近似 | 编不过 / 与样本 `kern.boottime` 不一致 | 补头 + 改 `sysctlbyname("kern.boottime")` |
| 12 | `Keychain.mm` | `bb_keychain_random()` 声明了没实现 | 链接错误 | 补 `SecRandomCopyBytes` + `/dev/urandom` 兜底 |
| 13 | `TokenReset.mm` | `bb_uninstall_ui()` 声明了没实现；`presentViewController` 前没判空 | 链接错误 / 空指针崩溃 | 补实现 + 判空 + `isBeingDismissed` 处理 |
| 14 | `HookEngine.mm` | `find_segment` 用 `mh->flags` 顶替 slide；`ObjcHook` 里存 `Class` 在 C++ 结构里 ARC 不安全 | 段地址算错 → GOT 扫描必然失败；ARC 报错 | 用 `_dyld_get_image_vmaddr_slide(i)`；改 `__unsafe_unretained Class` |
| 15 | 全局 | 缺失 `bb_async_*` 5 个实现（`NativeAPI` 一直在调） | 链接错误 | 新增 `Async.mm`（任务表 + 状态机 + `queued/running/succeeded/cancelled/timed_out/failed`） |
| 16 | `Tweak.xm` | 没启动 keepalive，后台激活后不生效 | 行为缺失 | `%ctor` 里 `bb_activation_keepalive(300)` |
| 17 | `Makefile` | 缺 `Activation.mm` / `Async.mm` / `ShieldCrypto.mm`，行尾 `\` 被替换坏 | 漏编 | 重写文件列表 + `makefile_check.py` 守住 |

## 1.5 clang 真编译又抓出的 6 个错（`selfcheck` 看不出来的那类）

| # | 文件 | 问题 | 为什么必须改 | 修法 |
|---|---|---|---|---|
| 18 | `ASShield.mm` | 手写了 `- (void).cxx_destruct` / `- .cxx_construct` | clang 23 直接 `expected selector for Objective-C method`；样本里这两个方法是**编译器为 C++ ivar 生成**的（`std::unique_ptr<aishield::async::Task>`），不是人手写的 | 删除手写版本，改为注释说明来源 |
| 19 | `Activation.mm` | `const uint8_t *p = data.bytes;` | ObjC++ 不允许 `const void *` → `const uint8_t *` 隐式转换 | 显式 `(const uint8_t *)data.bytes` |
| 20 | `ShieldCrypto.mm` | 同上两处：`data.bytes` / `out.mutableBytes` | 同上（`void *` → `uint8_t *`） | 显式转换 |
| 21 | `ShieldCrypto.mm` | `[NSMutableData dataWithData:iv]` 返回类型不确定 | 换成 `[[NSMutableData alloc] initWithData:iv]`（`NSData` 确定性 API） | 改写法 |
| 22 | `Http.mm` | 调用了 `BBRBuildURLRequest`，实际函数叫 `BBBuildURLRequest` | **纯笔误**，链接期才会炸；clang 直接点名 | 修正 2 处 |
| 23 | `ShieldRuntime.mm` | `int mib[4] = { …, getpid() }` | `pid_t` 在部分平台是 64 位 → C++11 窄化报错 | 拆成先声明后赋值 + `(int)` 显式转 |

顺带修掉的两个**工具自身**问题：

- `tools/clang_check.py` 之前把 `fatal error:` 当 0 个错误（`Tweak.xm` 的临时目录 `-I.` 失效），
  导致一个失败的文件被报成 ✅ —— 已改为「退出码非 0 也算失败」+ 绝对 `-I` 路径，并做了负向自测。
- 假 SDK 里 `CFNotificationCallback` 返回类型、`thread_state_t`、`NSFastEnumeration` 所有权等缺漏，
  一律按 Apple 头文件的真实签名补齐（否则会误报源码有错）。

## 1.6 交叉编译（arm64 iOS）又抓出的 3 个错

在 GitHub Actions 上用 clang + `iPhoneOS15.6.sdk` + `ld64.lld` 真编 arm64 时暴露的问题：

| # | 文件 | 问题 | 修法 |
|---|---|---|---|
| 24 | `src/HookEngine.mm` | `__builtin___clear_cache` 在 Darwin 上生成对 `__clear_cache` 的调用，而 iOS SDK 的 libSystem **不导出**该符号 → `ld64.lld: error: undefined symbol: __clear_cache` | 改成 Apple 官方 `sys_icache_invalidate()`（`libkern/OSCacheControl.h`），与样本行为一致 |
| 25 | `tools/logos_shim.py`（CI 用） | 把 `%ctor {` 换成函数头后又补了一个 `}`，而源文件本来就带右括号 → `extraneous closing brace` | 不再补括号，并加「展开后大括号必须平衡」的校验 |
| 26 | `tools/build_ios.sh`（CI 用） | 生成的 `build/Tweak.mm` 里 `#include "include/BBTweak.h"` 找不到（相对路径基准变了） | 补 `-I src`（同时保留 `-I src/include`） |

另外修掉一个**测试自身的假失败**：`token_parity_test.py` / `e2e_test.py` 原来按 base64 **字符**翻转来验证篡改检测，
但末位字符的填充位不参与解码 →「改了等于没改」，签名照样通过 → CI 偶发红。改为**翻转 payload 字节**后重编码，确定性失败。

## 1.7 第二轮审核（保真度差距修复）

| # | 文件 | 问题 | 后果 | 修法 |
|---|---|---|---|---|
| 27 | `BBTweak.plist` | 只注入 `com.apple.springboard`，但 tweak 需要 hook 目标 App | tweak 在目标 App 里根本不加载 | 改成 `com.apple.UIKit.CoreApplication`（UIKit 全量注入） |
| 28 | `ASValue.cpp` | `asString()` 在类型不匹配时抛 `"optional is absent"` | 报错串语义错误——`optional is absent` 是 Optional 访问失败，类型不匹配应抛 `"invalid"` | 拆成两种情况：Optional+!present → `"optional is absent"`；非 STRING → `"invalid"` |
| 29 | `NativeAPI.mm` | `http_request`/`http_send` 把 config map 的 method 和 url 都取 `a[0]` | HTTP 请求方法与 URL 完全错乱 | 改为 `BBShieldObjectToDict(a[0])` 把 shield map 展平成 NSDictionary，新增 `BBShieldObjectToObjC`/`BBShieldObjectToDict` |
| 30 | `NativeAPI.mm` | 所有 `apple_keychain_*` 和 `apple_plist_*` 函数把 handle 传成 `nil` | keychain/plist 操作必然失败（query dict 里 service/account 全 nil） | 新建 `BBRegisterHandle`/`BBLookupHandle` 全局 handle 注册表；`open` 返回 ID 字符串，其余函数按 ID 查回真实 handle |
| 31 | `AppRules.mm` | `BBAppRuleGroupPayload=1` 和 `BBAppRuleGroupRet1=1` 枚举值碰撞 | payload 和 ret1 命中后返回值相同，下游无法区分 | 改为 Payload=1/Ret1=2/Ret2=3/Ret3=4/Ret4=5（无碰撞） |
| 32 | `Http.mm` | `download_resume` 完成判定 `buf.length > 0` 几乎永远为真 | 第一次收到任意数据就误判下载完成并 rename | 改为 `chunk length==0 || respStatus==416 || buf.length >= expectedContentLength`，新增 `respStatus`/`respTotal` 捕获 |
| 33 | `ShieldRuntime.mm` | `hw.optional.breakpoint` 在所有 ARM64 设备上返回 1 | 反调试检查在所有真机上永久触发 → `startup_error` | 删除该检查；原样用的是 `sysctl(P_TRACED) ×2`，不是这个 |
| 34 | `ShieldRuntime.mm` | 只注册 `_dyld_register_func_for_add_image`，缺 remove_image | 镜像卸载时模块表不清理 | 补 `bb_on_image_removed` 回调 + `_dyld_register_func_for_remove_image` 注册 |
| 35 | `Device.mm` | `boot_time` fallback 用 `time(NULL) - systemUptime` | `systemUptime` 是 Mach 绝对时间（休眠不递增），结果偏大 | `kern.boottime` 不可用时返回 0，不用 uptime 近似 |
| 36 | `Makefile` | `ARCHS = arm64 arm64e` 与 control `iphoneos-arm64` 不一致；注释提及不存在的 `_LOGOSFLAGS` | 打包架构不匹配；误导 | 改为 `ARCHS = arm64`；删掉 `_LOGOSFLAGS` 注释行 |

mock SDK 补两个声明：`NSHTTPURLResponse.expectedContentLength`/`statusCode` 和 `_dyld_register_func_for_remove_image`。

**验证**：`clang_check.py --object` 16/16 0 错 0 警 16 个 `.o`；`selfcheck.py` 0；`makefile_check.py` 16/16；`token_parity_test.py` 500/500。

---

## 2. 为缩差距补上的结构（原先缺的组件）

| 新文件 | 对应样本证据 | 作用 |
|---|---|---|
| [src/ShieldCrypto.mm](src/ShieldCrypto.mm) + `include/ShieldCrypto.h` | `shield::crypto::LocalCipher` / `CipherProvider`、`ASR1`(0xef5c47)、`block0..block4`、`payload`、`dataDict`、`gzip/deflate/x-gzip`、libz 的 `inflateInit2_/inflateReset2` | LocalCipher 流密码（HMAC 计数器 keystream）、zlib 解压、分块头校验、`bb_payload_load()` 装配 payload |
| [src/Async.mm](src/Async.mm) | `aishield::async::Task/Outcome/Pool/Executor/Cancellation`、`executor shutdown`、`thread constructor failed` | async 任务表与状态机（脚本 native `async_delay/status/cancel/result/error` 的真实后端） |
| `ShieldRuntime.mm::bb_scan_threads_for_breakpoints` | `task_threads`(2)、`thread_get_state`、`vm_read_overwrite`、`vm_region_recurse_64`、`task_set_exception_ports` | 扫每个线程 PC 上的 `BRK`/`EXC_BREAKPOINT`，把断点检测从"只看 P_TRACED"补到"线程级" |
| `HookEngine.mm::bb_hook_got` | `__DATA_CONST,__got` + 段名串 | 真 fishhook：扫 `__DATA_CONST`/`__DATA` 找到绑定槽再改写，而不是只打桩 |
| `ShieldRuntime.mm::installHooksIfAuthorized` | `discovery_http_` → `payload` → hooks | 把授权、payload 装载、hook 安装串成样本里的完整链路 |
| `TokenReset.mm` 三个动作 | `actionWithTitle:style:handler:` ×3 类、`UIPasteboard setString:` | 「复制机器码 / 重新校验 / 重置授权（删 `token_saved`）」三键弹窗 |

---

## 3. 与原插件**仍然存在的差距**（按严重度）

### P0 —— 影响"能不能直接用"

1. **还没在 iOS 三元组上构建**：本机 clang 能过 x86_64 的语法/类型/ARC/代码生成（16/16，0 错 0 警，16 个 `.o`），
   但 `arm64-apple-ios15` 需要 macOS + Xcode SDK + Theos。剩下的是工程配置/框架细节，不是语法问题：
   ```bash
   export THEOS=~/theos && cd src && make package
   ```
2. **业务内核不在 dylib 里**：`as_vm` 字节码解释器、机器码/令牌的**原始算法**都在 shield 加密模块
   （2.2.1 里连 `verified` 都有诱饵串 `verif1ed`）。本工程是**等价实现**：
   - 机器码：`HMAC-SHA256(pepper+salt, 指纹规范化串)` → 32 hex 大写（形态与样本一致，算法非原版）；
   - token：`base64url(payload).HMAC-SHA256(33B key)`（自建协议，非原版）。
3. **hook 条目 schema 未定论**：`class/sel/imp/types/image/symbol` 的字段名是 [DER] 推断，
   真实字段要等 `block0..4` 解出来才能确认（需要真机抓 `discovery` 响应）。

### P1 —— 影响"像不像"

4. **TLS 栈**：原样本自带（`TLS1-3-*`、`master secret`、`CAPSULE`、`socks5h`、`verify_tls`）；
   本工程用 `NSURLSession`。**键名与语义一致，实现不同**（因此 `cross_origin_redirects` 等
   精细开关只是"接受参数但未逐条实现"）。
5. **StoreKit 2 收据**：原样本链接 `libswiftCore/Concurrency/Foundation` + `StoreKit.Transaction`/
   `VerificationResult`；本工程只有 `authorizeWithReceipt:` 骨架 + 日志，缺 Swift 桥。
6. **`ASHttpProgressSubscription`**：原为 `shared_ptr<aishield::network::ProgressSubscription>`，
   本工程用 `NSTimer` 采样。进度字段一致，回调线程模型简化。

### P2 —— 影响"细节一致"

7. **弹窗文案**：样本里 UI 文案串没解出来（`0xc39584` 没吐明文，可能由 payload 下发），
   当前中文文案是自拟。
8. **反注入强度**：原样本还有 `vm_region_recurse_64` 全内存扫描、`task_set_exception_ports`
   接管异常端口；本工程实现了 `sysctl` + 线程断点扫描，未接管异常端口。
9. **方法体**：原所有方法体 OLLVM 平坦化；本工程按 ivar/编码/调用序列还原，**行为等价、指令不等价**。
10. **`ASShieldRecord`**：2.2.1 已移除该类，本工程同样不实现（`shield::Record` 在 C++ 侧）。

---

## 4. 怎么复跑

```bash
cd D:\teng\bbtweak221
python -X utf8 tools\clang_check.py --object  # 真实 clang：语法/类型/ARC/代码生成（目标：16/16，0 错）
python -X utf8 tools\selfcheck.py             # 静态硬错误（目标：0）
python -X utf8 tools\makefile_check.py        # 文件列表一致（目标：16/16）
python -X utf8 tools\token_parity_test.py     # 客户端/服务端 token 算法一致（目标：500/500）
python -X utf8 server\license_server.py --selftest
python -X utf8 server\license_server.py --port 8791     # 起服务后按 REPORT 5.4 打请求
```

真机编译（macOS）：

```bash
export THEOS=~/theos && cd src && make package
```

---

## 5. 建议的下一步（按性价比）

1. **macOS + Theos 编一次**，把 ARC/框架/宏的残余问题一次清掉（这是唯一能把 P0-1 关闭的动作）。
2. 真机上用 Frida hook 三处：`http_send`（看 `verify_http_`/`discovery_http_` 的真实 URL 与字段）、
   `apple_device_info`（确认指纹实际字段集）、`hook_install_all` 的入口（看 hook 条目 schema）。
   拿到真实报文后，`Activation.mm` 的请求体与 `HookEngine` 的字段名可以直接对齐。
3. 把 `block0..4` 的解密结果落地成 `payload.json`，反推 `hooks[]` 的真实 schema，
   再回填 `AppRules.mm` / `HookEngine.mm`（这一步能把 P0-3 关掉）。
