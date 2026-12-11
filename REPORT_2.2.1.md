# BBTweak 2.2.1.dylib 深度逆向报告

> 样本：`D:\teng\BBTweak-2.2.1.dylib`（19,563,856 字节）
> SHA256：`B42A6C3D4AD29BAF1BA30F9D6CBCE0DB823C03214AF66497F24BF0A50BF926B6`
> UUID：`323BE28F-EBBC-3987-8FA0-AD2C169CBCBD`
> 分析目录：`D:\teng\bbtweak221`（全部脚本可复跑，见 `TOOLS.md`）

---

## 0. 一句话结论

BBTweak 2.2.1 是一个跑在 **AIShield（shield:: / as_vm / aishield::）加固 SDK** 之上的 iOS
注入框架：dylib 本体只提供「目标 App 识别 → 授权校验 → hook 引擎 → 脚本 VM → HTTP/TLS →
Keychain/文件/设备信息 native 层 → 长按弹窗+剪贴板 UI」，**业务规则（哪些 App、哪些 hook、
授权算法）全部在 shield 加密模块与 `verify_http_` 下发的 `payload` 里**，不在 dylib 明文。

2.2.1 相对 2.0.7 的加固升级：常量几乎全部搬进密文池（CFString 明文从 115 条降到 2 条），
**硬编码 bundle id 从 3 个减到 2 个**（只剩 `tv.rexnow.app`、`flux.inchmade.app`），
新增第 4 组匹配规则 `ret4`，并新增 `__thread_bss`/`__s_async_hook`/`__swift56_hooks` 等
Swift/async 段。

---

## 1. 结构指纹

| 项 | 值 |
|---|---|
| 类型 | Mach-O 64-bit ARM64，`MH_DYLIB`（filetype 6） |
| 平台 | iOS，`minos 15.0`，`sdk 16.4`（LC_BUILD_VERSION plat=2） |
| 加密 | `LC_ENCRYPTION_INFO_64 cryptid=0`（**未加密，可静态分析**） |
| 符号 | 已 strip；`LC_SYMTAB` 531 个符号，**517 个导入**，381 个 `__stubs` |
| 函数边界 | `LC_FUNCTION_STARTS` → **18118 个函数** |
| 绑定 | `DYLD_CHAINED_FIXUPS`：**854 bind**（导入符号槽）+ **18511 rebase**（内部指针） |
| 自引用 | `LC_ID_DYLIB/LC_LOAD_DYLIB = /usr/lib/BBTweak.dylib` |

段/节布局：

```
__TEXT        vm=0x00000000 size=0x0e78000(W)   __text 0x5eec..0xd61a8c (13.4MB)
              __stubs 0xd61a8c(0x11dc) __init_offsets 0xd62c68
              __objc_methlist 0xd62c70  __const 0xd721a0(0x7236a)  __cstring 0xde4510
              __swift5_typeref/__constg_swiftt/__swift5_reflstr/__swift5_fieldmd/__swift5_types
              __unwind_info __eh_frame __objc_classname __objc_methname __objc_methtype
__DATA_CONST  vm=0x00e78000 size=0x000c000    __got __const(0xe78e98, 0xa4c0) __cfstring
                                              __objc_classlist __objc_protolist __objc_const
__DATA        vm=0x00e84000 size=0x0013400    __objc_selrefs(158) __objc_classrefs(54)
                                              __objc_ivar __objc_data __data(0xe847e0, 0x12b2a9)
                                              __thread_vars __s_async_hook __swift56_hooks
                                              __thread_bss __bss __common
__LINKEDIT    vm=0x00fb8000 size=0x002fc000
```

关键观察：

* `__init_offsets` 只有 2 项：`0x00b523f8`、`0x00c2dc74` —— 两个静态构造函数（mod init）。
* `__objc_classlist` 只有 **5 个类**，方法表在 `__TEXT,__objc_methlist`，**relative method list**
  （entsize=0x8000000c，name 偏移指向 `__objc_selrefs` 槽需二次解引用）。
* `__objc_methname` 仅 198 条、`__cfstring` 仅 **2 条** —— 相比 2.0.7 的 115 条 CFString，
  2.2.1 把常量彻底搬进密文池。
* 依赖库：Foundation / UIKit / Security / CoreFoundation / SystemConfiguration / StoreKit /
  libz.1 / libc++.1 / **libswiftCore + libswift_Concurrency + libswiftFoundation**（2.0.7 没有）。

导入面（151 条去 libcxx 后）透露的能力：

```
objc runtime  : objc_msgSend(542 调用点) class_addMethod class_replaceMethod
                method_getImplementation method_getTypeEncoding objc_getClass object_getClass
                object_getClassName ivar_getOffset class_copyMethodList …
安全/反调试    : sysctl sysctlbyname(6) task_threads(2) task_set_state task_set_exception_ports
                vm_read_overwrite vm_region_recurse_64 vm_protect vm_deallocate mach_task_self_(22)
dyld          : _dyld_register_func_for_add_image(6) _dyld_register_func_for_remove_image(3)
                _dyld_get_image_header/name/vmaddr_slide/image_count
进程/文件      : _NSGetExecutablePath(6) dlopen(4) dlsym(17) getenv NSHomeDirectory
Keychain      : SecItemAdd/CopyMatching/Update/Delete SecRandomCopyBytes kSec* 常量
StoreKit      : _$s8StoreKit11TransactionVMa / VerificationResult（收据/交易校验）
Swift         : swift_allocObject / getTypeByMangledNameInContext / …（~70 条）
```

---

## 2. 加固体系：AIShield 2.2.1

C++ 类型名在 `__TEXT,__const` 里是**明文**（这是唯一的结构线索），可读出三层组件：

```
shield::        Module / Type / Object / Record / Bytes / Array / Map / Intrinsic
                validate(Module const&) / LanguageFailure / CompatibilityError
                runTextIntrinsic(Intrinsic, vector<as_value> const&, function<void(unsigned long)> const&)
shield::crypto  LocalCipher / CipherProvider
as_vm::         execute(unsigned long, vector<as_value> const&)      → 脚本 VM
                startAsync(unsigned long, vector<as_value> const&)
aishield::async Task / Outcome / Pool / Executor / Cancellation / CompletionSource
                Timeout / Failure / dispatchTo(OS_dispatch_queue*)
aishield::network Client / Request / Response / Progress / ProgressSubscription
                RetryableTransport / RequestOperation / ProgressSnapshot
```

### 2.1 字符串加密（编译期逐字节展开）

密文池从 `__DATA,__data` 起点 `0xe847e0` 开始，明文写回 `__data` 高位区（如 `0xe84a00`）。
解密不是循环，而是**每字节 20~60 条指令的直线展开**，散布在 300+ 个函数里，例如
`0xbf0c28` 里的一个段落：

```asm
0x7b20  strb w12, [x19]            ; dst[0]
0x7b24  ldrb w12, [x3]             ; src[0]
0x7b28  and  w15, w12, #0xffffffef ; 清 bit4
0x7b2c  sub  w12, w12, w15, lsl #1
0x7b30  sub  w12, w12, #0x11
0x7b34  strb w12, [x19, #1]
```

单字节变换混用 `bic/orn/mvn/and/orr/eor/add/sub` 组成的 MBA 表达式，配合 bit 翻转。
**结论：静态不可读，但可模拟执行还原**（见第 6 节，本报告 2159 条明文即由此得到）。

### 2.2 OLLVM 混淆

* **控制流平坦化**：`mov/movk` 常量 + 状态比较分发（如 `0x85c074..0x85c120` 的
  6 个 32-bit 常量 + `cmp/b.eq`）。
* **MBA（指令替换）**：`and+add+sub` 等价 `add`、`bic/bic/orr` 等价 `andn`、
  `orn/orn` 等价 `orn`、`mvn` + `eor` 组合等。
* **不透明谓词**：读 `__DATA`/`__bss` 全局（如 `0xe7d048`、`0xf30850`、`0xfb5130`）
  做算术后与常量比较，恒真/恒假用来插死代码与 `brk #1` 陷阱
  （`0x865798: brk #1` 就是这类"不可能分支"的落点）。

### 2.3 数据段对抗

`__DATA,__data` 1.22MB 中 1444 个 256B 块熵 > 6.0（随机填充），夹杂 NULL 槽与密文，
扰乱字符串/指针识别。`__TEXT,__const` 反向保留 C++ 类型名，是还原架构的最大线索。

### 2.4 反调试 / 反注入

`sysctl`(2) / `sysctlbyname`(6) 查 `P_TRACED`、`hw.optional.breakpoint`；
`task_threads` + `thread_set_state`/`task_set_state`/`task_set_exception_ports` +
`vm_read_overwrite`/`vm_region_recurse_64` + `vm_protect` 做线程/内存扫描（断点、注入检测）；
`_dyld_register_func_for_add_image`(6) 在镜像加载回调里检查新注入的 dylib。

---

## 3. 内嵌组件清单（2.2.1 实测）

| 组件 | 证据（解密串 / 类型名） |
|---|---|
| **as_vm 脚本 VM**（AngelScript 风格） | `as_vm::execute`、`as_vm::startAsync`、`as_value`、`AsyncRun`、`Execution` |
| **shield 模块系统** | `shield::validate(Module const&)`、`runTextIntrinsic`、`LanguageFailure`、`CompatibilityError`、`record schema mismatch`、`optional is absent` |
| **shield::crypto** | `LocalCipher`、`CipherProvider`、`ASR1`、`/dev/urandom`、base64 表 |
| **aishield::async** | `Task::subscribe`、`CompletionSource::dispatcher`、`Pool`、`Executor`、`Timeout`、`executor shutdown`、`thread constructor failed`、`stop handler failed` |
| **aishield::network** | `Request/Response/Progress/RetryableTransport`、`download_resume`、`.aishield-resume-`、`ASR1` |
| **自研 HTTP 客户端** | `POST/PATCH/HEAD`、`Range: bytes=`、`If-Range:`、`Content-Range`、`ETag`、`Retry-After`、`proxy_env`、`socks5h`、`HTTP/1.`、`TCP4/TCP6`、`WWW-Authenticate:`、`Proxy-authenticate:`、`Capsule-protocol:` |
| **zlib** | `inflate/inflateEnd/inflateInit2_/inflateReset2`、`gzip/deflate/x-gzip` |
| **TLS** | 自实现 TLS 栈（`TLS1-3-*`、`master secret`、`verify_tls`、`cross_origin_redirects`） |
| **hook 引擎** | `class_addMethod`/`class_replaceMethod`/`method_getImplementation`/`ivar_getOffset` + `__LINKEDIT/__TEXT/__DATA/__DATA_CONST` 段名（Mach-O inline hook） |
| **UI** | `UIAlertController`/`UIAlertAction`/`UIPasteboard`/`UILongPressGestureRecognizer`/`UIWindowScene` |
| **StoreKit** | `Transaction`/`VerificationResult`（`sandboxReceipt` 收据校验） |
| **Swift** | `__TtCs12_SwiftObject`、`$s…` 70+ 条 Swift 符号、`swift_Concurrency` |

### 3.1 脚本侧可见的 native 函数（全部从密文解出）

```
http      : http_request  http_send  http_send_progress  http_progress  http_progress_create
            ~http_progress(析构)
async     : async_delay  async_status  async_cancel  async_result  async_error
keychain  : apple_keychain_open  apple_keychain_get_string  apple_keychain_get_bytes
            apple_keychain_contains  apple_keychain_add_string  apple_keychain_add_bytes
            apple_keychain_update_string  apple_keychain_update_bytes
            apple_keychain_set_string  apple_keychain_set_bytes  apple_keychain_remove
plist     : apple_plist_open  apple_plist_contains  apple_plist_remove
            apple_plist_get_*  apple_plist_set_*  (路径 "Library/Preferences" + ".plist")
fs        : apple_fs_list  apple_fs_mkdir  apple_fs_create_file  apple_fs_read  apple_fs_write
            apple_fs_append  apple_fs_copy  apple_fs_move  apple_fs_remove  apple_fs_home
            apple_fs_exists  apple_fs_temp  apple_fs_is_file  apple_fs_is_directory
            apple_fs_stat  apple_fs_group  (.as-fs-%08x%08x.tmp 原子写)
device    : apple_device_info  apple_device_uptime  apple_device_boot_time
            time_now  time_now_ms  process  processName  uptime
```

`apple_device_info` 的字段（与 2.0.7 一致）：
`hw.machine`、`model`、`os_name`、`os_version`、`os_build`（`kern.osversion`）、
`memory_bytes`、`cpu_count`、`active_cpu_count`、`is_simulator`、`uptime_seconds`、
`boot_time_unix`。

Keychain 可访问级别枚举：`when_unlocked_device_only`、`after_first_unlock_device_only`、
`when_passcode_set_device_only`。

HTTP 请求配置键（`_HttpRequest` 结构体字段）：
`method`、`url`、`host`、`headers`、`query`、`body`、`form`、`json`、`multipart`、
`multipart_parts`、`upload_file`、`download_file`、`download_path`、`download_resume`、
`timeout_ms`、`connect_timeout_ms`、`max_redirects`、`follow_redirects`、
`cross_origin_redirects`、`redirect_unsafe_methods`、`redirect_origins`、
`retry_max_attempts`、`retry_unsafe_methods`、`retry_transport_errors`、`retry_after`、
`retry_statuses`、`retry_base_delay_ms`、`retry_max_delay_ms`、`retry_jitter`、
`max_request_bytes`、`max_response_bytes`、`verify_tls`、`proxy`、`proxy_env`、
`content_type`、`filename`。
进度键：`request_bytes`、`response_bytes`、`header_bytes`、`upload_file_bytes`、
`download_file_bytes`、`body_bytes`、`uploaded_bytes`、`downloaded_bytes`、`upload_total`、
`attempt`、`redirect`、`status`、`queued`、`running`、`succeeded`、`cancelled`、`timed_out`、
`failed`、`retrying`。

---

## 4. ObjC 层（5 个类，完整还原）

`__objc_classlist @0xe83398` → 5 个类；方法表为 relative（entsize 0x8000000c，name 指向
`__objc_selrefs` 槽）。全部方法体都被 OLLVM 平坦化，语义按 ivar 偏移 + 属性 + 上下文还原。

### ASShieldObject（isa 来自外部 bind，super 为根类）
```objc
@interface ASShieldObject : NSObject
- (instancetype)initWithShieldValue:(const as_value *)value;   // @24@0:8r^{as_value=}16  imp 0x85c058
- (const as_value *)copyShieldValue;                            // ^{as_value=}16@0:8      imp 0x85c94c
- (void)dealloc;                                                // v16@0:8                 imp 0x85cd70
@end
// ivar: _shieldValue (as_value, offset 8), size 16
```
2.0.7 里的 `initWithShieldObject:error:` / `initWithSnapshot:` / `observeOnQueue:…` 已挪到
ASAsyncTask / ASHttpProgress。

### ASAsyncTask
```objc
@interface ASAsyncTask : NSObject
- (instancetype)initWithShieldObject:(id)o error:(NSError **)e;              // 0x8728ec
- (void)cancel;                                                             // 0x8731e0
- (BOOL)observeOnQueue:(dispatch_queue_t)q completion:(id)cb error:(NSError **)e; // 0x873a68
- (void).cxx_destruct;   // 0x873e94
- (void).cxx_construct;  // 0x874dd0
@end
// ivar: std::unique_ptr<aishield::async::Task> _task
```

### ASHttpProgress（只读属性镜像 aishield::network::ProgressSnapshot）
```objc
@interface ASHttpProgress : NSObject
- (instancetype)initWithSnapshot:(const void *)snap;
@property (readonly) unsigned long uploadedBytes;   // Q @0x896858
@property (readonly) unsigned long downloadedBytes; // Q @0x8969b8
@property (readonly) long uploadTotal;              // q @0x896cbc
@property (readonly) long downloadTotal;            // q @0x896f48
@property (readonly) unsigned long attempt;         // Q @0x897240
@property (readonly) unsigned long redirect;        // Q @0x8973e0
@property (readonly, copy) NSString *status;        // @ @0x897754
@end
// ivar 顺序与上表一致，size 64
```

### ASHttpProgressSubscription
```objc
- (instancetype)initWithProgress:(id)p queue:(dispatch_queue_t)q
          intervalMilliseconds:(unsigned long)i handler:(id)h error:(NSError **)e; // @56@0:8@16@24Q32@?40^@48
- (void)cancel;
// ivar: std::shared_ptr<aishield::network::ProgressSubscription> _subscription
```

### BBTokenResetGestureTarget（`UIGestureRecognizerDelegate`）
```objc
- (void)pressed:(UILongPressGestureRecognizer *)g;                                    // 0xc2ad04
- (BOOL)gestureRecognizer:(id)g shouldRecognizeSimultaneouslyWithGestureRecognizer:(id)o; // 0xc2d9e8
```
配合 `UILongPressGestureRecognizer`（`initWithTarget:action:`、`setMinimumPressDuration:`、
`setNumberOfTouchesRequired:`、`setCancelsTouchesInView:`、`setDelaysTouchesBegan/Ended:`）
挂在 keyWindow 上 —— 长按 → 弹窗（`UIAlertController` @0xc39584）→ 复制机器码/激活码
（`UIPasteboard setString:` @0xc3f8e0）。

`__objc_methname` 里另有：`activationState`、`connectedScenes`、`windows`、
`containerURLForSecurityApplicationGroupIdentifier:`、`objectForInfoDictionaryKey:`、
`executablePath`、`generalPasteboard`、`alertControllerWithTitle:message:preferredStyle:`、
`isBeingDismissed`、`instanceSize`…

---

## 5. 关键函数（2.2.1 地址）

| 功能 | 函数 | 证据 |
|---|---|---|
| 静态构造 #1 | `0x00b523f8` | `__init_offsets` |
| 静态构造 #2 / 字符串解密 | `0x00c2dc74` | `__init_offsets`，含 409 个 ldrb/strb 对 |
| 巨型解密块 #1 | `0x0005eec` | `__text` 首函数，解密 C++ 类型名与常量表 |
| **目标 App 匹配（核心业务）** | `0x00bf0c28` | 4×`hasSuffix:`、构建 `payload`/`ret1`/`ret2`/`ret3`/`ret4` |
| 授权校验 | `0x00c47ec0` | `verified` / `not_authorized` / `discovery_http_` / `verify_http_` |
| hook 安装 / 状态机 | `0x00ace9c8` | `hooks_installed` / `hook_not_authorized` / `hooks_pending` |
| native 函数表（keychain/device） | `0x007a73f4` | `apple_keychain_*`、`apple_device_info` |
| native 函数表（plist/fs） | `0x0074ad90` | `apple_plist_*`、`apple_fs_*`、`filesystem failure` |
| native 函数表（http/async） | `0x001dda4` | `http_*`、`async_*` |
| 弹窗 | `0x00c39584` | `alertControllerWithTitle:message:preferredStyle:` + `presentViewController:` |
| 剪贴板 | `0x00c3f8e0` | `generalPasteboard` + `setString:` |
| bundle 判定 | `0x00b9137c`、`0x00c406b0` | `bundleIdentifier` 唯一两处调用点 |
| shield suite 路径 | `0x0032fa40` | `AIShield/ASB3/suite2/` |

### 5.1 目标 App 匹配 `0xbf0c28`（伪代码，等价源码见 `src/AppRules.mm`）

```c
// x0 = sret, x2 = bundleId(NSString*), 返回 shield 配置里选中的规则组
NSString *bid = [bundleId description];                 // 0xbf0c68 → objc_msgSend
Module *mod  = tlv_get(&s_moduleKey);                   // 0xbf0c50 ldar [0xfb5130]
Value *payload = mod->lookup("payload");                // 0xbf0c94..0xbf0ccc 用 33 字节 key
                                                        //   "j4c9887df5817eedbefd57d0c98837e77"
int group = 0;
if (payload->kind == 8 /*Array*/) {                     // 0xbf0d30  cmp w8,#8
    for (Value *v : *payload) {
        NSString *s = [NSString stringWithUTF8String:v->cstr];
        if ([bid hasSuffix:s]) { group = 1; break; }    // 0xbf0ea8
    }
}
if (mod->lookup("ret1")->kind == 8) { … group = 1; }    // 0xbf0f2c
if (mod->lookup("ret2")->kind == 8) { … group = 2; }    // 0xbf1090
if (mod->lookup("ret3")->kind == 8) { … group = 3; }    // 0xbf1210
if (mod->lookup("ret4")->kind == 8) { … group = 4; }    // 0xbf1390   ← 2.2.1 新增
return makeResult(group, mod);
```

要点：

1. **2.2.1 的硬编码 App 只剩 2 个**：`tv.rexnow.app`（明文写回 `0xf6dede`）与
   `flux.inchmade.app`（`0xf6df10`），由另一个函数 `0xbea034` 处理
   （两处 `isEqualToString:` = 0xbeac28 / 0xbeb3a0；见 `pseudo/rex_inchmade_0xbea034.c`）。
   2.0.7 里明文硬编码的 3 个（`com.lianjunent.arkrpg` / `com.moonsofa.MoonSofa` /
   `es.produkt.app.panels`）在 2.2.1 中已消失 —— 其余目标 App 全部由 `payload` 下发，
   本地只做**后缀匹配**。
2. `hasSuffix:` 出现 5 次（0xbf0eac / 0xbf1008 / 0xbf1168 / 0xbf12d0 / 0xbf170c），
   对应 `payload` / `ret1` / `ret2` / `ret3` / `ret4` 五处调用。
3. 键名不是密文，而是**用 `movz/movk` 现场拼进栈槽**的，所以静态看不到字符串
   （本报告用 `mkstr.py` 还原：`payload`、`ret1`、`ret2`、`ret3`、`ret4`）。
4. 33 字节常量 `j4c9887df5817eedbefd57d0c98837e77` 是 shield 模块查找的 key，明文在
   `__cstring @0xde4b94`。
5. 该函数同时引用 `CFBundleShortVersionString` / `CFBundleVersion`，对应
   `version_not_supported` / `build_not_supported` 闸门。

### 5.2 授权校验 `0xc47ec0`

引用串：`verified`(0xf7cf6b)、`not_authorized`(0xf7cf8f)、`discovery_http_`(0xf7d220)、
`verify_http_`(0xf7d23d)、`token_saved`、`sandboxReceipt`。流程（与 2.0.7 一致并补全）：

```
① shield::validate(Module) 校验模块签名/版本 → version_not_supported / build_not_supported
② 设备指纹 apple_device_info(11 字段) → LocalCipher/CipherProvider → 机器码
③ 本地校验：keychain(token_saved) 与指纹比对 → verified / not_authorized
④ 联网：discovery_http_* 拉 hook 配置；verify_http_* 上报指纹+机器码换 token
⑤ 失败兜底：sandboxReceipt（StoreKit Transaction/VerificationResult）
⑥ 结果决定 ace9c8 是否安装 hook：hooks_installed / hook_not_authorized
```

### 5.3 hook 状态机字符串（全部解密得到）

```
hooks_installed  hooks_empty  hooks_unchanged  hooks_pending
hook_install_incomplete  hook_restart_required  hook_not_authorized
hook_failed  hook_bridge_error  hook_bridge_error:
verified  not_authorized  authorization_failed  not_started  token_saved
version_not_supported  build_not_supported  bbversion_too_old  startup_error
discovery_http_  verify_http_  AS_E_TIMEOUT  AS_E_HTTP_
```

### 5.4 机器码 → 后台远程激活（完整链路）

**这条链的六段，前五段在 dylib 里全部可见：**

| # | 动作 | 样本位置 | 证据 |
|---|---|---|---|
| ① | 采集设备指纹（11 字段） | 表 `0x7a73f4` → `apple_device_info` | 字段串 `hw.machine`/`os_build`/`memory_bytes`/`boot_time_unix`… |
| ② | 指纹 → 机器码（32 hex） | shield 加密脚本（`LocalCipher`/`CipherProvider`） | hex 字母表 `0123456789ABCDEF` @`0xd9f8f5`（引用者 `0x8bc490`/`0x8bc600`/`0x8db380`）、`0123456789abcdef` @`0xd9f8e4`、一批 32hex 常量 `0xf6bca0`/`0xf6c040`/`0xf6c1e0`…、33 字节 key `j4c9887df5817eedbefd57d0c98837e77` |
| ③ | 展示 + 复制 | `pressed:` `0xc2ad04` → 弹窗 `0xc39584` → `UIPasteboard setString:` `0xc3f8e0` | `actionWithTitle:style:handler:` @`0xc3cfbc`、`alertControllerWithTitle:message:preferredStyle:` |
| ④ | 上报机器码 / 拉配置 | `0xc47ec0` → `http_send`（表 `0x1dda4`） | 前缀串 `verify_http_` @`0xf7d23d`、`discovery_http_` @`0xf7d220`、错误 `AS_E_TIMEOUT` @`0xf7d1ed`、`AS_E_HTTP_` |
| ⑤ | token 落 keychain | `SecItemAdd/Update` @`0x7c9c18`/`0x7c9828` | 键名 `token_saved` @`0xf7d1d5`，access = `when_unlocked_device_only` |
| ⑥ | 判定 → 装 hook | `0xc47ec0` → `0xace9c8` | `verified` @`0xf7cf6b` / `not_authorized` @`0xf7cf8f` / `hook_not_authorized` @`0xf54a80` |

**为什么"只把机器码发给后台就能激活"**：机器码是设备指纹的**确定性摘要**，一台设备算出来永远一样；
客户端在 ④ 里**只上报、不判定**，判定权全部在服务端；⑤ 把服务端给的 token 存进 keychain；
⑥ 只有在拿到 `verified` 时才安装 hook。所以"后台激活"的实质就是：

```
用户 → 长按 → 弹窗看到 32 位机器码 → 复制 → 发给客服/后台
后台 → 在授权库把这条机器码置为 authorized（可带功能组与到期时间）
客户端 → 下一次 verify_http_（启动时 + 轮询）拿到签名 token → verified → hooks_installed
```

**注意 2.2.1 的一个加固细节**：解出的串里有 `verif1ed`（`0xf7dd2b`，把 `i` 写成 `1`）这类
**诱饵串**，说明存在"字符串比较式"判定；同时 `verified` 的判定既看 keychain 里的 `token_saved`
又看在线结果 —— 前者让已激活设备可离线使用，后者让后台能随时吊销（下次 verify 不再签发 token）。

**重建实现（已实测跑通）**：

* 客户端：[src/Activation.mm](src/Activation.mm) —— `bb_machine_code()`（HMAC-SHA256 →
  32 hex 大写）、`bb_machine_code_display()`（4 位分组便于口述/输入）、
  `bb_verify_with_backend()`（上报 + 二次校验服务端签名 + 绑定机器码/App/到期）、
  `bb_activation_keepalive()`（轮询，远程激活后无需重装）、`bb_activation_entry()`（本地 token 优先）。
* 服务端：[server/license_server.py](server/license_server.py) ——
  `POST /v1/verify`（上报换 token）、`GET /v1/discovery`（下发 `payload`/`block0..4`）、
  `POST /admin/activate`（**远程激活 = 写库**）、`POST /admin/revoke`、`/admin/list`，
  token = `base64url(payload).base64url(HMAC-SHA256(SIGN_KEY, payload))`。

实测（`--selftest` 与真实 HTTP 全跑过）：

```
GET  /health                          → 200 {"ok":true}
POST /v1/verify   （未激活）           → {"state":"not_authorized","reason":"unregistered"}
POST /admin/activate {code,app,plan,days:365}
POST /v1/verify   （已激活）           → {"state":"verified","token":"eyJhIjoi…","expire_at":…}
GET  /v1/discovery?code=…             → {"state":"verified","payload":{…},"blocks":{block0..4}}
POST /admin/revoke                    → 再 verify → {"state":"not_authorized","reason":"revoked"}
篡改 token 任意 3 字节                 → 签名校验失败（verify_token → None）
```

**要让这套不好破的四个点**（原样本的弱点在第 3 点）：

1. token 必须**服务端签名**并绑定 `机器码 + App + 到期 + nonce`；
2. 机器码必须由**不可伪造的硬件字段**参与（`hw.machine` + 系统 build + 稳定存储里的随机盐），
   否则同型号设备可能撞码；
3. **不要只做"token == 机器码"的本地比较** —— 2.2.1 的本地路径看起来就是这种比较，
   一旦被改成无条件 `verified` 即可绕过；
4. 心跳 + 吊销 + 功能组（`plan`）要落在 `discovery` 里，否则激活后无法降级/封禁。

---

## 6. 复现方法（本次实际执行，脚本全部在 `D:\teng\bbtweak221`）

1. **结构解析** `bb.py`：自写 Mach-O 解析器
   —— 段/节、`LC_SYMTAB`、`LC_FUNCTION_STARTS`、`DYLD_CHAINED_FIXUPS`（bind + **rebase**
   全解码，这一步是后面一切的前提）、`__stubs` → 381 个 stub 的符号映射、
   ObjC（classlist/class_ro_t/relative method list/ivar/property/protocol/selref/cfstring）、
   `adrp+add` / `adrp+ldr` 交叉引用（numpy 向量化，13602 个目标）。
2. **字符串解密** `dec.py`：Unicorn ARM64 全镜像映射；444 个导入符号在假页建 `ret` 桩、
   数据类符号单独分配槽；**应用 18511 个 rebase**；然后对
   「引用 `__DATA` 的 1669 个函数」和「全部 18118 个函数入口」两轮从入口模拟，
   比对 `__DATA_CONST+__DATA` 差异，只收「整段被改写且以 `\0` 结尾」的可打印串。
3. **基本块级模拟** `blockscan.py`：函数入口会被 OLLVM 谓词改道，因此再按基本块切分，
   只挑「块内有 adrp+add 指向 `__DATA`」的块，直接从块首模拟，绕开前置失败路径。
4. **内联字符串还原** `mkstr.py`：`movz/movk/mov(orr)` → 立即数，`sub/add` → 栈基址别名，
   `strb/strh/str/w` → 栈槽字节；每次写入后立刻尝试取 NUL 结尾可打印串，抓出
   `payload` / `ret1..ret4` / `http` / `json` / `text` / `set1` / `AISh` 等。
5. **串→代码映射** `usage.py`：对 2159 条解密串逐个做 xref，得到 2971 个使用点、
   353 个引用函数 —— 这一步把"字符串清单"变成"源码结构"（`usage_map.txt`）。
6. **追踪式反编译** `trace.py`：Unicorn 里跑目标函数，用最小 Foundation/objc shim
   （`description`/`hasSuffix:`/`isEqualToString:`/`stringWithUTF8String:`/`mainBundle`/
   `bundleIdentifier`/`UTF8String` …）把 `objc_msgSend` 序列打印成可读伪代码；
   并自动跳过「未安装的回调 `blr xN`」，遇到 `brk #1`（OLLVM 陷阱）时输出最后 16 条 PC，
   便于定位是哪条不透明谓词把路径带偏。

**产出统计**：解密串 **2159** 条（其中 C++ 类型名 45、`E<hex>` 常量 95）、内联拼装串 33 条、
明文字符串 6384 条、ObjC 5 类/158 selref/54 classref、xref 13602 目标、353 个函数的串使用表。

**已知边界（不夸大）**：
* 目标 App 清单与 hook 脚本本体在 `payload` 里，dylib 内只有匹配器 —— 静态无法列全。
* 机器码算法在 shield 加密脚本内，dylib 明文只有指纹字段与 keychain 存取。
* 方法体全部 OLLVM 平坦化，`pseudo/` 里的伪代码是**语义级还原**（按 ivar 偏移、属性、
  调用序列推导），不是逐指令等价的反编译输出。

---

## 7. 与 2.0.7 的差异

| 项 | 2.0.7 | 2.2.1 |
|---|---|---|
| 大小 | 18,049,328 | 19,563,856 |
| 函数数 | 17377 | **18118** |
| 导入符号 | 408 | **517** |
| bind / rebase | 742 / — | 854 / **18511** |
| CFString 明文 | 115 | **2** |
| 明文硬编码 bundle id | 3 个（arkrpg / MoonSofa / panels） | **2 个（tv.rexnow.app / flux.inchmade.app）** |
| 匹配规则组 | payload/ret1/ret2/ret3 | payload/ret1/ret2/ret3/**ret4** |
| Swift | 少量 | **新增 libswift_Concurrency/Foundation + `__swift56_hooks`/`__s_async_hook`** |
| ObjC 类 | 6（含 ASShieldRecord） | 5（ASShieldRecord 移除，ASHttpProgress 拆出属性） |

---

## 8. 交付物索引

```
D:\teng\bbtweak221\
  REPORT_2.2.1.md            ← 本文件
  README.md                  ← 怎么复跑
  TOOLS.md                   ← 六个脚本的用法
  analysis_decoded_final.txt      ← 2159 条解密字符串（tag/va/明文）
  analysis_mkstr.txt         ← 内联拼装串
  analysis_objc.json         ← ObjC 全景（类/方法/ivar/property/selref/cfstring）
  analysis_selrefs.txt       ← 158 个 selector 与槽地址
  analysis_plain_strings.txt ← 6384 条明文字符串（__const/__cstring/methname/...）
  analysis_strings_raw.txt   ← 数据段原始可打印串（含未解密的）
  usage_map.txt              ← 串 → 函数 → 使用点
  src\                       ← 重建的源码树（Theos 工程，见 src\README.md）
  pseudo\                    ← 关键函数语义级反编译伪代码
```

