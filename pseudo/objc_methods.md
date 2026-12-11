# ObjC 层：类、方法、实现地址与还原要点

数据来源 `analysis_objc.json`（本目录上一级的脚本 `bb.py objc` 生成），
全部来自 `__objc_classlist @0xe83398` → `class_ro_t` → relative method list。

## 方法表（imp 为 dylib 内 VA）

| 类 | 方法 | 类型编码 | imp |
|---|---|---|---|
| ASShieldObject | `initWithShieldValue:` | `@24@0:8r^{as_value=}16` | 0x85c058 |
| ASShieldObject | `copyShieldValue` | `^{as_value=}16@0:8` | 0x85c94c |
| ASShieldObject | `dealloc` | `v16@0:8` | 0x85cd70 |
| ASAsyncTask | `initWithShieldObject:error:` | `@32@0:8@16^@24` | 0x8728ec |
| ASAsyncTask | `cancel` | `v16@0:8` | 0x8731e0 |
| ASAsyncTask | `observeOnQueue:completion:error:` | `B40@0:8@16@?24^@32` | 0x873a68 |
| ASAsyncTask | `.cxx_destruct` | `v16@0:8` | 0x873e94 |
| ASAsyncTask | `.cxx_construct` | `@16@0:8` | 0x874dd0 |
| ASHttpProgress | `initWithSnapshot:` | `@24@0:8r^v16` | 0x8963d4 |
| ASHttpProgress | `uploadedBytes` | `Q16@0:8` | 0x896858 |
| ASHttpProgress | `downloadedBytes` | `Q16@0:8` | 0x8969b8 |
| ASHttpProgress | `uploadTotal` | `q16@0:8` | 0x896cbc |
| ASHttpProgress | `downloadTotal` | `q16@0:8` | 0x896f48 |
| ASHttpProgress | `attempt` | `Q16@0:8` | 0x897240 |
| ASHttpProgress | `redirect` | `Q16@0:8` | 0x8973e0 |
| ASHttpProgress | `status` | `@16@0:8` | 0x897754 |
| ASHttpProgress | `.cxx_destruct` | `v16@0:8` | 0x8978f4 |
| ASHttpProgressSubscription | `initWithProgress:queue:intervalMilliseconds:handler:error:` | `@56@0:8@16@24Q32@?40^@48` | 0x897ce8 |
| ASHttpProgressSubscription | `cancel` | `v16@0:8` | 0x89868c |
| ASHttpProgressSubscription | `.cxx_destruct` | `v16@0:8` | 0x898d50 |
| ASHttpProgressSubscription | `.cxx_construct` | `@16@0:8` | 0x899ae0 |
| BBTokenResetGestureTarget | `pressed:` | `v24@0:8@16` | 0xc2ad04 |
| BBTokenResetGestureTarget | `gestureRecognizer:shouldRecognizeSimultaneouslyWithGestureRecognizer:` | `B32@0:8@16@24` | 0xc2d9e8 |

## ivar / property

```
ASShieldObject             ：_shieldValue (as_value)          instanceSize = 16
ASAsyncTask                ：_task (unique_ptr<aishield::async::Task>)   = 16
ASHttpProgress             ：_uploadedBytes Q, _downloadedBytes Q, _uploadTotal q,
                             _downloadTotal q, _attempt Q, _redirect Q, _status @"NSString"
                             instanceSize = 64，7 个属性全是 readonly
ASHttpProgressSubscription ：_subscription (shared_ptr<aishield::network::ProgressSubscription>) = 24
BBTokenResetGestureTarget  ：无 ivar（UIGestureRecognizerDelegate）
```

属性编码 `TQ,R,N,V_…` / `T@"NSString",R,C,N,V_status` 说明全部是
**nonatomic + readonly**（`C` 表示 copy），即"镜像只读快照"，与
`aishield::network::ProgressSnapshot` 语义一致。

## 还原要点

1. **全部方法体被 OLLVM 平坦化**：例如 `uploadedBytes`（本应是 `return _uploadedBytes;`）
   的反汇编是从 `movz/movk` 常量 + `cmp/b.eq` 分发开始的 100+ 条指令。
   因此实现的等价物由 **ivar 偏移 + 属性编码 + 调用序列** 反推，
   见 `../src/ASShield.mm`。
2. **`ASShieldRecord` 在 2.2.1 中被移除**（2.0.7 的 classlist 有 6 个类，现在 5 个），
   它的角色由 `shield::Record`（C++ 侧）承担。
3. `__objc_classrefs` 54 个类引用、`__objc_selrefs` 158 个 selector，
   完整清单见 `../analysis_selrefs.txt`；按引用次数排序的前几名是
   `length`(27)、`UTF8String`(18)、`class`(13)、`isKindOfClass:`(13)、
   `isEqualToString:`(12)、`hasSuffix:`(5)。
4. `hasSuffix:` 的 5 个调用点全在 `0xbf0c28`（目标 App 匹配器），
   `isEqualToString:` 的 12 个调用点中有 2 个在 `0xbea034`
   （`tv.rexnow.app` / `flux.inchmade.app` 特例），见
   `rex_inchmade_0xbea034.c`。
