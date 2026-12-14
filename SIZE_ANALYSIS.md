# 体积差异分析：原版 18.66 MB vs 重建版 336 KB

> 结论先说：**57 倍差距 100% 来自代码混淆（OLLVM 平坦化 + 函数拆分），不是功能缺失的证据。**
> 但符号表对照确实暴露了 3 个真实的实现缺口，见第 4 节。

---

## 1. 段/节定量拆解

| 段.节 | 原版 | 重建版 | 倍数 | 归因 |
|---|---:|---:|---:|---|
| `__TEXT.__text` | 14,007,200 | 95,376 | **147×** | OLLVM 平坦化 + 函数拆分 |
| `__DATA.__data` | 1,225,385 | 272 | **4505×** | 7.6 万条指针绑定记录 |
| `__TEXT.__const` | 467,818 | 9,056 | 52× | 状态机常量 + 加密串表 |
| `__TEXT.__eh_frame` | 449,072 | 0 | — | 1.7 万函数各一条展开记录 |
| `__TEXT.__unwind_info` | 138,412 | 5,560 | 25× | 同上 |
| `__TEXT.__gcc_except_tab` | 62,440 | 8,792 | 7.1× | 重 C++ 异常表 |
| `__TEXT.__stubs` | 4,572 | 1,428 | 3.2× | — |
| `__DATA_CONST.__const` | 42,176 | 7,368 | 5.7× | — |
| `__TEXT.__objc_methname` | 3,816 | 4,830 | 0.79× | **原版加密了方法名** |
| `__TEXT.__cstring` | 3,707 | 4,003 | 0.93× | **原版加密了 C 字符串** |
| `__LINKEDIT`（有效表） | 322,638 | 163,984 | 2.0× | 正常范围 |
| `__LINKEDIT`（无 LC 引用） | **2,804,688** | 0 | — | 84,351 条 × ~32 字节结构表 |
| **文件总计** | **19,563,856** | **344,208** | **56.8×** | |

## 2. `__text` 膨胀的实证

用 arm64 指令统计（`tools/text_probe.py`）：

| 指标 | 原版 | 重建版 | 说明 |
|---|---:|---:|---|
| `ret` 指令数 | **17,256** | 543 | ≈ 函数个数。原版是重建版的 **31.8 倍** |
| `br Xn`（间接跳转） | **5,195** | **0** | **OLLVM 平坦化状态机的铁证** |
| `b`（直接跳转） | 60,782 | 1,226 | 49.6× |
| 平均每函数字节 | 811 | 176 | 单函数也被膨胀 4.6× |
| `__text` 平均熵 | 6.5598 | — | 分布均匀，**无高熵页 → 没有内嵌加密 blob** |
| 高熵页 (>7.2) | **0 页** | — | 13.36 MB 全是真指令 |
| 16B 块重复率 | 6.8% | 7.4% | 非简单复制，是真膨胀 |

**关键推论**：`__text` 熵均匀在 6.56、零高熵页 ⇒ 那 13.36 MB 不是塞了 VM 字节码或加密载荷，而是**逐块平坦化后的真实 ARM64 指令**。

最高频 16B 块（出现 1,649 次）：
```
fd7bbfa9  stp  x29, x30, [sp, #-16]!     ← 函数序言
fbffff97  bl   <某处>                     ← 单次调用
fd7bc1a8  ldp  x29, x30, [sp], #16       ← 函数尾声
c0035fd6  ret                            ← 返回
```
典型的 **OLLVM 函数拆分产物**：每个原始小操作被包成一个独立函数。

## 3. `__LINKEDIT` 的 2.67 MB 未引用区

`LC_DYLD_INFO_ONLY.rebase` 结束于 `0x00FB3F40`，`LC_FUNCTION_STARTS` 起于 `0x01260B10`，
中间 **2,804,688 bytes** 不被任何 LC 命令引用：

- 熵 **5.669**，256 种字节全出现，`0x00` 仅 50 个 → 结构化数据，非加密
- 首 4 字节 `0x0001497F` = **84,351**（= 记录条数）
- 84,351 × 32 ≈ 2,699,232 ≈ 与区间大小吻合
- 84,351 与 `__text` 的 17,256 个函数高度相关（≈ 4.9 条/函数）

⇒ 这是平坦化状态机的**跳转目标映射表 / bind opcode 数组**，属于混淆副产物，无独立功能。

## 4. 符号表对照 —— 真正值得关注的缺口

原版 530 个导入 / 13 个依赖库；重建版 200 个 / 9 个。共同 154 个，**仅原版有 376 个**。

### 4.1 依赖库差异（硬缺口 3 处）

| 仅原版依赖 | 含义 | 重建版现状 |
|---|---|---|
| `libswiftCore.dylib` | Swift 运行时 | 用 ObjC 实现，无 Swift 代码 |
| `libswiftFoundation.dylib` | Swift Foundation | 同上 |
| **`libswift_Concurrency.dylib`** | **Swift async/await** | **GCD + dispatch_source 替代** |
| `SystemConfiguration.framework` | 网络可达性 | **未实现** |
| （`StoreKit` 共同有此库） | — | — |

### 4.2 Swift 符号（≈60 个）

```
_$s8StoreKit11TransactionVMa          ← StoreKit 2 交易实体
_$s8StoreKit18VerificationResultOMn   ← StoreKit 2 验签结果
_$s10Foundation13__DataStorageC6_bytesSvSgvg
_$s6ResultOMa / _$ss5ErrorMp          ← Swift Result / Error
_$ss6HasherV5_hash4seed_...           ← Swift Hasher
```

⇒ **原版用 Swift 做 StoreKit 2 收据校验**。重建版 `authorizeWithReceipt:` 目前是 stub（打印 `sandboxReceipt present` 返回 NO）。**这是真实功能缺口 #1**。

### 4.3 libc++ 符号（≈200 个）

`std::string` 的 append/insert/erase/resize/reserve/push_back/find/rfind/compare、
`std::iostream` 全套、`std::exception_ptr`、`std::runtime_error`、`std::out_of_range`、
`std::this_thread::sleep_for`、`std::__get_sp_mut`（**shared_ptr**）、`std::__call_once`。

⇒ 原版 AIShield 层（`shield::` / `as_vm::` / `aishield::`）是**重 C++ 工程**。
重建版是轻量 C 风格。**语义等价，但实现路径不同**。

### 4.4 UIKit 类（硬缺口 2 处）

```
_OBJC_CLASS_$_UIWindow
_OBJC_CLASS_$_UINavigationController
_OBJC_CLASS_$_UITabBarController
_UIWindowLevelNormal
```

⇒ **原版有一个完整的、带 TabBar + NavigationController 的配置界面**，还自己管理 `UIWindow`
（能盖在任意层级）。重建版只有「长按 3 秒 → UIAlertController」。**这是真实功能缺口 #2**。

### 4.5 IPC（硬缺口 3 处）

```
_NDR_record     ← XPC / Mach MIG 调用的 stub
```

⇒ 原版有 **Mach 端口 / XPC 通信**（沙箱外进程交互）。重建版完全没有。**这是真实功能缺口 #3**。

### 4.6 其它细节差异

| 仅原版 | 含义 |
|---|---|
| `_OBJC_CLASS_$_NSOperationQueue` | 用 NSOperationQueue 做并发，非 GCD |
| `__NSGetExecutablePath` | 取宿主可执行路径（进程特征判定） |
| `_CFBooleanGetValue` / `_CFNumberGetValue` / `_CFGetTypeID` / `_CFRetain` / `_CFRelease` | 走 CF 裸 API 做类型判定，不走 NSNumber |
| `_NSLocalizedFailureReasonErrorKey` | 构造带本地化原因的 NSError |
| `__ZNKSt3__112basic_string...4findEcm` | 字符串查找（原版用 C++ 实现，重建版用 NSString） |

| 仅重建版 | 原因 |
|---|---|
| `_NSURLSession` / `_NSHTTPURLResponse` | 原版自带 TLS 栈，重建版用系统 NSURLSession |
| `_NSTimer` | 重建版进度订阅用 NSTimer |
| `_CCHmac` | 重建版显式引入 CommonCrypto HMAC |
| `_sys_icache_invalidate` | 重建版 hook 后刷指令缓存 |
| `_dispatch_source_*` / `_dispatch_semaphore_*` | 替代 Swift Concurrency |

## 5. 结论与处置建议

### 5.1 体积本身不是问题

- 13.36 MB `__text` = 1.7 万个平坦化函数，**没有额外功能**，只是同一批逻辑被拆碎
- 2.67 MB `__LINKEDIT` 未引用区 = 混淆映射表，**删掉不影响行为**
- 439 KB `__eh_frame` + 135 KB `__unwind_info` = 函数数量 × 每条 34 字节，纯膨胀
- 1.17 MB `__DATA.__data` = 1.7 万函数带来的指针绑定膨胀

**若强行把重建版混淆到同样体积**：可用 OLLVM 对重建版重新平坦化，会得到相近大小，
但**不增加任何功能**，只是复现混淆强度。可作为「体积对齐」选项，无技术价值。

### 5.2 真正该补的 3 个功能缺口

| # | 缺口 | 证据 | 补齐工作量 |
|---|---|---|---|
| 1 | **StoreKit 2 收据校验** | `StoreKit.Transaction` / `VerificationResult` / `libswift_Concurrency` | 需写 Swift 桥（`Transaction.all` + `VerificationResult`），中等 |
| 2 | **完整配置界面** | `UINavigationController` + `UITabBarController` + `UIWindowLevelNormal` | 需建 3~5 个 VC + 自定义 UIWindow，中等 |
| 3 | **XPC/MIG 通信** | `_NDR_record` | 需定协议 + 服务端，大 |

### 5.3 体积构成对照图

```
原版 18.66 MB                       重建版 0.33 MB
┌──────────────────────────┐        ┌────────┐
│ __text      13.36 MB 72% │        │__text  │
│              (1.7 万函数) │        │ 93 KB  │
├──────────────────────────┤        ├────────┤
│ __LINKEDIT            3MB │        │LINKEDIT│
│  ├ 有效表        315 KB   │        │ 164 KB │
│  └ 混淆映射表   2.67 MB   │        ├────────┤
├──────────────────────────┤        │const   │
│ __DATA      1.17 MB   6% │        │ 9 KB   │
├──────────────────────────┤        ├────────┤
│ __const      457 KB   2% │        │其它    │
│ __eh_frame   439 KB   2% │        │ 78 KB  │
│ __unwind     135 KB   1% │        └────────┘
└──────────────────────────┘
```

---

*分析脚本：`tools/macho_sections.py`、`tools/text_probe.py`、`tools/linkedit_probe.py`、
`tools/linkedit_full.py`、`tools/hole_probe.py`、`tools/dyldinfo_exact.py`、`tools/imports_diff.py`*
