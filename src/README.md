# BBTweak 2.2.1 重建源码树

> 这些文件是**按 dylib 逆向结果重建的源码**，不是厂商原始工程。
> 每个函数/常量后面都标注了证据位置（dylib 虚拟地址或解密出来的字符串），
> 便于逐条核对：`D:\teng\bbtweak221\REPORT_2.2.1.md` 第 2/5 节。
>
> 形态：Theos tweak 工程（iOS 15+，arm64/arm64e），编译产物等价于
> `/usr/lib/BBTweak.dylib`（样本自带 `LC_ID_DYLIB = /usr/lib/BBTweak.dylib`）。

## 分层（与样本一致）

| 层 | 文件 | 样本证据 |
|---|---|---|
| 入口 / 构造函数 | `Tweak.xm` | `__init_offsets` = `0xb523f8`、`0xc2dc74` |
| shield 运行时（模块/校验/授权/反调试） | `ShieldRuntime.mm` | `shield::validate`、`CompatibilityError`、`0xc47ec0`、`task_threads`/`vm_read_overwrite` |
| 脚本 VM + 值模型 | `ASValue.cpp`（`include/ASValue.h`） | `as_vm::execute`、`as_vm::startAsync`、`as_value`（16 字节 POD） |
| shield::crypto / payload 分块 | `ShieldCrypto.mm` | `LocalCipher`、`ASR1`、`block0..4`、`inflateInit2_`/`inflateReset2` |
| aishield::async | `Async.mm` | `Task/Outcome/Cancellation`、`queued…failed` 状态串 |
| ObjC 桥接 | `ASShield.mm` | 5 个类的 method list（0x85c058…0x89868c） |
| native 函数表 | `NativeAPI.mm` | `apple_*` / `http_*` / `async_*` 全部函数名 |
| Keychain / Plist / FS / 设备 | `Keychain.mm` `Plist.mm` `FS.mm` `Device.mm` | `SecItem*` 5 处调用点、`Library/Preferences`、`apple_fs_*`、`apple_device_info` 字段 |
| HTTP 栈 | `Http.mm` | `_HttpRequest` 32 个配置键、`Range: bytes=`、`Retry-After`、断点续传 |
| 目标 App 匹配 | `AppRules.mm` | `0xbf0c28`：payload/ret1..ret4 + `hasSuffix:`；`0xbea034` 两个特例 |
| 授权入口 | `ShieldRuntime.mm::startup` + `bb_activation_entry` | `0xc47ec0`：verified/not_authorized/discovery_http_/verify_http_ |
| hook 引擎 | `HookEngine.mm` | `class_addMethod`/`class_replaceMethod` + `__got` 改写 + 段名 |
| UI（长按/弹窗/剪贴板） | `TokenReset.mm` | `0xc2ad04`、`0xc39584`、`0xc3f8e0` |
| **机器码 + 远程激活** | `Activation.mm` + `../server/license_server.py` | 机器码 32hex、`verify_http_`/`discovery_http_`、`token_saved`、`verified`→`hooks_installed` |

> 审核记录（修掉的 23 个硬错误 + 剩余差距）见 [../REVIEW.md](../REVIEW.md)；
> 自动检查：`python ../tools/clang_check.py --object`（真实 clang，16/16 文件 0 错 0 警，产出 16 个 `.o`）、
> `python ../tools/selfcheck.py`（0 错）、`python ../tools/makefile_check.py`（16/16）、
> `python ../tools/token_parity_test.py`（500/500）。
> clang 用 [../tools/mocksdk](../tools/mocksdk) 假 SDK 只替代 Apple SDK 的**声明**，不替代编译器。

## 激活链路（两端都在本仓库里可跑）

```
① apple_device_info（11 字段）
② 机器码 = HMAC-SHA256(内嵌 pepper+salt, 指纹规范化串) → 32 hex 大写
③ 长按 → UIAlertController 显示 + 「复制」写剪贴板
④ POST /v1/verify  {code, app, ver, build, nonce}   ← verify_http_
⑤ 后台把 code 置 authorized（这就是"远程激活"）→ 返回签名 token
⑥ 客户端校验 token（签名 + 绑定 + 到期）→ 写 keychain token_saved
⑦ verified → 装 hook（hooks_installed）；否则 hook_not_authorized
⑧ GET /v1/discovery?code=… 周期性拉 payload/block0..4（也用于吊销/降级）
```

服务端自检与端到端测试：

```bash
python ../server/license_server.py --selftest        # 签名/篡改/过期自检
python ../server/license_server.py --port 8791       # 起服务
# 另见 ../REPORT_2.2.1.md 第 5.4 节的实测请求序列
```

## 构建

```bash
export THEOS=~/theos
make package                       # 产出 .deb
# 或只编译：make
```

`control` 里的 `Architecture: iphoneos-arm64` 对应样本 cputype `ARM64`；
若要给 arm64e 机器用，把 `ARCHS` 改成 `arm64e` 重新编译。

## 与原 dylib 的差异（诚实说明）

* **业务规则不在源码里**：哪些 App、哪些 hook、授权算法都在 shield 加密模块与
  `payload` 下发内容中，本工程只实现"匹配器 + 装载器 + native 层 + UI"，与原 dylib 一致。
* **方法体是语义级还原**：原方法体全部被 OLLVM（控制流平坦化 + MBA + 不透明谓词）
  处理过，本工程的实现按 ivar 偏移、属性修饰、调用序列与字符串推断，行为等价但指令不等价。
* 需要真实授权才能跑通完整链路；未接 `payload` 时只走"未授权"分支。
