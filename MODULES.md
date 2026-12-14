# 三模块补齐记录：StoreKit 2 桥 / TabBar 配置界面 / XPC

> 起因：`SIZE_ANALYSIS.md` 的符号表对照指出原版有 376 个导入符号是重建版没有的，
> 其中三类构成**真实功能缺口**（不是混淆膨胀）：
> Swift StoreKit 2 收据校验、`UINavigationController`+`UITabBarController` 配置界面、`_NDR_record` XPC/MIG。
> 本文件记录这三块的实现。

---

## 0. 结果总览

| 指标 | 补齐前 | 补齐后 | 变化 |
|---|---:|---:|---|
| 源文件 | 16 | **19** | +3 |
| `__TEXT.__text` | 95,376 | **140,460** | +45 KB (+47%) |
| 函数数（`ret` 计数） | 543 | **621** | +78 |
| 本地符号（N_SECT） | 1,694 | **2,288** | +594 |
| dylib 体积 | 344,208 | **454,064** | +110 KB |
| Theos .deb | 51,396 | **75,780** | +24 KB |

新增文件：

| 文件 | 行数 | 职责 |
|---|---:|---|
| `src/include/BBStoreKit.h` | 108 | StoreKit 桥 C 接口 + 交易/结果模型 |
| `src/StoreKit2Bridge.mm` | ~700 | ObjC 实现：PKCS#7/ASN.1 解析 + SecTrust + 交易提取 |
| `src/StoreKitBridge.swift` | ~190 | Swift 实现：`Transaction.all` + `VerificationResult` + `AppStore.sync()` |
| `src/include/BBConfigUI.h` | 48 | 配置窗口 + 日志环接口 |
| `src/ConfigUI.mm` | ~800 | 5 个 tab 的 TabBar 界面 + 独立 UIWindow + 摇一摇 |
| `src/include/BBXPC.h` | 56 | XPC 双通道接口 |
| `src/XPCBridge.mm` | ~520 | libxpc（dlopen）+ CFMessagePort，14 个 op 的默认 handler |

---

## 1. StoreKit 2 桥

### 1.1 原版证据

```
_$s8StoreKit11TransactionVMa            StoreKit.Transaction 类型元数据
_$s8StoreKit18VerificationResultOMn     StoreKit.VerificationResult 类型元数据
_$s8StoreKit11TransactionVSHAAMc        Transaction : Hashable
_$s8StoreKit11TransactionVSQAAMc        Transaction : Equatable
_$s10Foundation4DataV19base64EncodedString7optionsSS...  Data → base64
libswiftCore.dylib / libswiftFoundation.dylib / libswift_Concurrency.dylib
__TEXT.__swift5_typeref (283B) / __constg_swiftt (180B) / __swift5_fieldmd (116B)
```

结论：原版有 Swift 层，用 `async/await` 走 StoreKit 2 的交易与验签结果。

### 1.2 双实现设计

Linux 上 Theos 用的 `theos/sdks` iPhoneOS SDK **不含 Swift module**，也没有 `swiftc`，
交叉编译 Swift 到 iOS 必然失败。因此做成两套**导出相同语义、可二选一**的实现：

```
            ┌─────────────────────────────────────────────┐
            │  bb_storekit_validate_receipt()  等 C 接口   │
            └───────────────┬─────────────────────────────┘
                            │
            ┌───────────────▼─────────────┐
            │  StoreKit2Bridge.mm          │
            │  #if BB_HAS_SWIFT            │
            └───┬───────────────────┬──────┘
                │ 1                 │ 0
    ┌───────────▼────────┐  ┌───────▼──────────────────┐
    │ StoreKitBridge.swift│  │ 同文件 ObjC 路径          │
    │ Transaction.all     │  │ appStoreReceiptURL        │
    │ VerificationResult  │  │ PKCS#7/ASN.1 → JSON       │
    │ AppStore.sync()     │  │ SecTrust 证书链           │
    └────────────────────┘  └──────────────────────────┘
        需要 Xcode/带 Swift 的 SDK        默认，Linux 可编
```

跨语言边界**只传 JSON 字符串**（`malloc` 分配、调用方 `free`），避免 ObjC 类与 Swift 结构体的桥接麻烦。

### 1.3 ObjC 路径的实现细节

**收据结构**（App Store 收据是 PKCS#7 SignedData）：

```
SEQUENCE (ContentInfo)
 ├ OID 1.2.840.113549.1.7.2 (signedData)
 └ [0]
    └ SEQUENCE (SignedData)
       ├ INTEGER version
       ├ SET digestAlgorithms
       ├ SEQUENCE (encapContentInfo)
       │  ├ OID 1.2.840.113549.1.7.1 (data)     ← 找这个
       │  └ [0]
       │     └ OCTET STRING                      ← payload 明文 JSON
       ├ [0] certificates                        ← 证书链
       └ SET signerInfos
```

实现了一个**最小 BER/DER TLV 解析器**（`ASN1ReadTag` / `ASN1ReadLength` / `ASN1ReadNode` /
`ASN1NextChild`），支持：
- 高 tag number 形式（`0x1F` 后续字节）
- 长形式长度（最多 4 字节）
- 不定长（`0x80` + EOC `00 00`，BER）
- 深度上限 24（防深度炸弹）

然后：
1. `HasSignedDataOID()` 确认是 PKCS#7 容器
2. `FindPKCS7Data()` 递归定位 `pkcs7-data` 的 OCTET STRING → payload
3. `CollectCertificates()` 从 `[0] IMPLICIT SET OF Certificate` 抽证书 DER
4. `BBVerifyCertificateChain()` → `SecTrustCreateWithCertificates` +
   `SecTrustSetAnchorCertificates` + `SecTrustEvaluateWithError`
5. `BBFillResultFromPayload()` → 解析 JSON，校验 `bundle_id` / `in_app` /
   `expires_date` / `cancellation_date`

**时间字段**：Apple 用 `"2024-01-31 07:12:34 Etc/GMT"`，`NSDateFormatter` 用两种
`dateFormat` 兜底（`yyyy-MM-dd HH:mm:ss VV` 与无时区形式）。

**根证书**：默认不注入，只做结构与字段校验；调用
`bb_storekit_set_root_certificate(appleRootCA_DER)` 后启用完整链校验。

### 1.4 验证

dylib 里命中的运行时特征：

```
✅ in_app                  ✅ expires_date          ✅ bundle_id
✅ appStoreReceiptURL      ✅ bb_storekit2_validate_json
✅ bb_storekit2_sync       ✅ BBStoreKitTransaction
```

### 1.5 怎么切到 Swift 路径

```bash
cd src && make package BB_HAS_SWIFT=1
```

前提：`$THEOS/toolchain/.../swiftc` 存在，且 SDK 带 `StoreKit.swiftmodule`。
此时 `bb_storekit_impl()` 返回 `"swift"`，ObjC 实现自动降为兜底（`__attribute__((weak))` 已被
Swift 强符号覆盖）。

---

## 2. TabBar 配置界面

### 2.1 原版证据

```
_OBJC_CLASS_$_UIWindow                   自建窗口，不挂宿主
_OBJC_CLASS_$_UINavigationController
_OBJC_CLASS_$_UITabBarController
_UIWindowLevelNormal                     以 Normal 为基准抬层级
_OBJC_CLASS_$_NSOperationQueue           界面数据刷新调度
```

结论：原版有完整的、带 TabBar 的配置界面，而非只有一个 `UIAlertController`。

### 2.2 结构

```
BBConfigWindow (UIWindow, windowLevel = UIWindowLevelNormal + 1)
 └ BBConfigTabBarController (UITabBarController)
    ├ [0] UINavigationController → BBAuthViewController    授权
    ├ [1] UINavigationController → BBRulesViewController   应用规则
    ├ [2] UINavigationController → BBHookViewController    Hook
    ├ [3] UINavigationController → BBLogViewController     日志
    └ [4] UINavigationController → BBAboutViewController   关于
```

| Tab | 内容 | 操作 |
|---|---|---|
| **授权** | 机器码 / 显示格式 / 授权状态 / Hook 状态 / StoreKit 实现 | 复制机器码、在线激活、刷新收据、查看权益、重置授权 |
| **规则** | 当前 bundle + 命中的 `ret1..ret4` + `special` | 刷新 |
| **Hook** | `hookState` / `authState` | 重装、卸载、强制装（跳过授权） |
| **日志** | 4096 行环形缓冲，1 秒刷新，自动滚底 | 清空、导出（`UIActivityViewController`） |
| **关于** | 名称/版本/签名/模块 key/StoreKit 实现 + 10 个设备指纹字段 + 收据信息 | — |

### 2.3 窗口策略（踩过的坑）

- 自建 `UIWindow`，`rootViewController = BBConfigTabBarController`
- `windowLevel = UIWindowLevelNormal + 1.0` 盖住宿主界面
- **iOS 13+ 必须把 `windowScene` 指向当前活跃 scene**，否则窗口不上屏：
  ```objc
  UIWindowScene *ws = BBCurrentWindowScene();   // 优先激活态，其次任一
  if (ws) gConfigWindow.windowScene = ws;
  ```
- 关闭时 `hidden = YES` + 清 `rootViewController` + 恢复原 key window
- `bb_config_show` / `bb_config_hide` 都做了主线程归一化（非主线程自动 `dispatch_async`）

### 2.4 三个入口

1. **长按 3 秒** → Alert → 「打开配置」
2. **摇一摇** → 直接弹（`bb_config_install_gestures()` 替换 `UIWindow -motionEnded:withEvent:`）
3. **XPC** → `{"op":"show_config"}`

摇一摇的实现（因为 `UIWindow` 是宿主类，无法子类化）：

```objc
static IMP gOrigMotionEnded = NULL;

static void BBShakeMotionEnded(UIWindow *self, SEL _cmd,
                               UIEventSubtype subtype, UIEvent *event)
{
    if (subtype == UIEventSubtypeMotionShake && bb_config_shake_enabled()) {
        bb_config_show();
        return;
    }
    if (gOrigMotionEnded)
        ((void (*)(id, SEL, UIEventSubtype, UIEvent *))gOrigMotionEnded)(self, _cmd, subtype, event);
}

gOrigMotionEnded = method_setImplementation(m, (IMP)BBShakeMotionEnded);
```

### 2.5 日志环

```objc
void bb_log_append(NSString *fmt, ...) NS_FORMAT_FUNCTION(1, 2);
NSArray<NSString *> *bb_log_snapshot(void);
```

固定 4096 行环形缓冲 + `NSLock`。已接入的位置：配置界面各操作、`ShieldRuntime`
收据校验、`Tweak.xm` 启动、`XPCBridge` 通道状态、KEEPALIVE。

### 2.6 验证

```
✅ BBConfigTabBarController   ✅ BBAuthViewController    ✅ BBRulesViewController
✅ BBHookViewController       ✅ BBLogViewController     ✅ BBAboutViewController
✅ UINavigationController     ✅ UITabBarController      ✅ motionEnded:withEvent:
✅ bb_log_append
```

---

## 3. XPC / CFMessagePort 控制通道

### 3.1 原版证据

```
_NDR_record    MIG 生成的 <serv>_server.c 解析请求时引用的 stub
```

MIG（Mach Interface Generator）意味着原版用 **Mach 端口**做跨进程通信。同层的现代替代有两个。

### 3.2 双通道

| 通道 | 接口 | 优点 | 缺点 |
|---|---|---|---|
| **libxpc** | `xpc_connection_create_mach_service` | 现代、结构化、有回包语义 | iOS 上是私有库，必须 `dlopen` |
| **CFMessagePort** | `CFMessagePortCreateLocal/Remote` | CoreFoundation 公开 API | 需要相同 Mach service 权限 |

**不直接链接 libxpc 的原因**：它不在公开 SDK 里，链接期会 `undefined symbol`。
`dlopen` 拿不到只是降级到 CFMessagePort，不会让整个 dylib 加载失败。

```objc
const char *paths[] = {
    "/usr/lib/system/libxpc.dylib",
    "/usr/lib/libxpc.dylib",
    "libxpc.dylib",
};
// 逐个 dlopen，dlsym 取 15 个符号：
//   xpc_connection_create_mach_service / set_event_handler / resume / cancel / activate
//   xpc_connection_send_message / send_message_with_reply_sync
//   xpc_dictionary_create / _create_reply / _set_string / _get_string
```

回包用 `xpc_dictionary_create_reply(msg)` + `xpc_connection_send_message(peer, reply)`。

### 3.3 协议（JSON over message）

两条通道都用 `{"payload": "<json string>"}` 封装；CFMessagePort 额外带 `msgid` 回传。
服务名：

```
com.bbtweak.runtime.xpc        (libxpc)
com.bbtweak.runtime.cfport     (CFMessagePort)
```

### 3.4 14 个 op

| op | 作用 | 返回 |
|---|---|---|
| `ping` | 探活 | `{ok, pong, impl, channel}` |
| `status` | 全量状态 | `{auth, hook, code, storekit, channel, logCount}` |
| `machine_code` | 取机器码 | `{code, display}` |
| `verify` | 激活（`remote:1` 强行走服务端） | `{ok, state, raw}` |
| `rules` | 查 app 规则 | `{bundle, rules, special}` |
| `log` | 取日志尾巴（`limit`） | `{lines, total}` |
| `entitlements` | 当前有效权益 | `{items:[{id,product,expires,revoked}]}` |
| `receipt` | 收据校验 | `{ok, status, verified, detail, hash}` |
| `show_config` / `hide_config` | 开关配置窗口 | `{ok, visible}` |
| `install_hook` / `unhook` | hook 装卸 | `{ok, hook}` |
| `reset` | 清 `token_saved` | `{ok}` |

### 3.5 客户端示例

```python
# 用 CFMessagePort（macOS/Linux 上需要对应实现），或直接跑 Objective-C 侧：
# 见 bb_xpc_call()：优先 libxpc，失败自动降级
NSDictionary *r = bb_xpc_call(@"com.bbtweak.runtime.xpc",
                              @{ @"op": @"status" }, 5.0);
```

设备上最省事的验证方式：配置界面的「Hook」tab 里点操作，看「日志」tab 里
`[XPC] start service=... channel=xpc running=1`。

### 3.6 验证

```
✅ com.bbtweak.runtime.xpc           ✅ com.bbtweak.runtime.cfport
✅ xpc_connection_create_mach_service ✅ xpc_dictionary_create_reply
✅ CFMessagePortCreateLocal          ✅ CFMessagePortSendRequest
✅ machine_code / show_config / entitlements / receipt / msgid / payload
✅ unknown op: 
```

---

## 4. 接线改动

| 文件 | 改动 |
|---|---|
| `src/Tweak.xm` | `%ctor` 里加 `bb_config_install_gestures()` + `bb_xpc_start_default(nil)` |
| `src/ShieldRuntime.mm` | `authorizeWithReceipt:` 从 stub 改成真调用 `bb_storekit_parse_receipt` / `bb_storekit_validate_receipt`，通过后置 `BBAuthStateVerified` 并装 hook |
| `src/TokenReset.mm` | 长按 Alert 加「打开配置」「刷新收据」两个按钮 |
| `src/Makefile` | 加 3 个 `.mm`；加 `BB_HAS_SWIFT` 开关；加 `-Wno-unused-function`（Theos 用 `-Werror`） |
| `tools/mocksdk/MockExt.h` | 新增 ~450 行：`NSDateFormatter`/`NSLocale`/`NSTimeZone`/`UITableViewController`/`UITableViewCell`/`UILabel`/`UITabBarItem`/`UIBarButtonItem`/`UIActivityViewController`/`UIEvent`/`SKPaymentQueue`/`SecTrust*`/`CFMessagePort*`/`objc_msgSend` 等 |
| `tools/mocksdk/{UIKit,StoreKit,CoreFoundation}/*.h` | shim 引入 `MockExt.h` |

---

## 5. 测试与 CI

| 检查 | 结果 |
|---|---|
| `tools/clang_check.py` | ✅ 19/19 文件 0 error |
| `tools/clang_check.py --object` | ✅ 19 个 .o 全部产出 |
| `tools/selfcheck.py` | ✅ 硬错误 0 |
| `tools/makefile_check.py` | ✅ Makefile 19 个 = src/ 19 个 |
| `tools/token_parity_test.py` | ✅ 500/500 |
| `tools/e2e_test.py` | ✅ 机器码→后台激活→token→discovery→吊销→篡改/绑定 全过 |
| CI run `#49193060224`（commit `2825b7c0`） | ✅ 3 job 全绿 |
| Theos 实际编译 | ✅ 19 文件 → Linking → Stripping → Signing → `com.bbtweak.runtime_2.2.1_iphoneos-arm64.deb` (75,780 B) |

### 已知限制

1. **Swift 路径默认关闭**：`theos/sdks` 的 iPhoneOS SDK 无 Swift module、无 `swiftc`。
   `StoreKitBridge.swift` 源码已交付，有 Xcode 或带 Swift 的 Theos 工具链时
   `make package BB_HAS_SWIFT=1` 即可切换。
2. **根证书未内嵌**：Apple Root CA 是二进制数据，不能凭空生成。需要调用方用
   `bb_storekit_set_root_certificate(der)` 注入；未注入时只做结构与字段校验。
3. **libxpc 依赖运行时**：取不到符号时自动降级到 CFMessagePort，`bb_xpc_channel()`
   会返回 `"cfmessageport"` 或 `"none"`。
4. **摇一摇需宿主 window 成为 first responder**：多数 App 可以，个别不行；
   长按 3 秒和 XPC 是不依赖它的兜底入口。
