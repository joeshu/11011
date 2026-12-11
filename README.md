# BBTweak 2.2.1 —— 逆向工作区

[![build](https://github.com/joeshu/11011/actions/workflows/build.yml/badge.svg)](https://github.com/joeshu/11011/actions/workflows/build.yml)

样本：`BBTweak-2.2.1.dylib`（19,563,856 字节，SHA256 `B42A6C3D…26B6`）
结论与证据：**[REPORT_2.2.1.md](REPORT_2.2.1.md)**　源码审核：**[REVIEW.md](REVIEW.md)**
重建源码：**[src/](src/README.md)**　语义级反编译：**[pseudo/](pseudo/README.md)**

## CI（GitHub Actions）

`.github/workflows/build.yml` 两个 job：

| job | 环境 | 做什么 |
|---|---|---|
| `checks` | ubuntu-latest | `selfcheck.py` 跨文件契约 → `makefile_check.py` → **真 clang** 语法/类型/ARC/代码生成 → token 双端一致性（500 组）→ license server 自检 → 激活链路端到端 |
| `theos` | macos-14 | 装 Theos + iOS SDK → `make package`（rootless + rootful）→ 上传 `*.deb` 与构建日志为 artifact |

本地等价命令：

```bash
python tools/selfcheck.py && python tools/makefile_check.py \
  && python tools/clang_check.py --object && python tools/token_parity_test.py \
  && python tools/e2e_test.py
```

## 先读什么

| 想知道 | 看 |
|---|---|
| 这东西是什么、怎么加固的、支持哪些 App | [REPORT_2.2.1.md](REPORT_2.2.1.md) 第 0–3、6 节 |
| 目标 App 匹配逻辑 / 授权流程 / hook 状态机 | 报告第 5 节 + [pseudo/apprule_0xbf0c28.c](pseudo/apprule_0xbf0c28.c)、[pseudo/auth_0xc47ec0.c](pseudo/auth_0xc47ec0.c) |
| ObjC 5 个类的完整方法表 | [pseudo/objc_methods.md](pseudo/objc_methods.md) |
| 明文常量（2159 条解密串） | [analysis_decoded_final.txt](analysis_decoded_final.txt) |
| 某条串被哪个函数用 | [usage_map.txt](usage_map.txt) |
| 想自己重跑一遍 | [TOOLS.md](TOOLS.md) |

## 关键数字

```
段        __TEXT 0x0..0xe78000 / __DATA_CONST / __DATA / __LINKEDIT
函数      18118（LC_FUNCTION_STARTS）
导入      517（381 个 __stubs）
绑定      854 bind + 18511 rebase（DYLD_CHAINED_FIXUPS）
ObjC      5 个类 / 158 selref / 54 classref / 2 个 CFString
常量      2159 条解密串 + 33 条内联拼装串 + 6384 条明文字符串
引用      13602 个 adrp+add/ldr 目标 → 2976 个串使用点、354 个引用函数
```

## 目录

```
bb.py             Mach-O 解析（段/符号/chained-fixups/rebase/ObjC/xref）
dec.py            Unicorn 函数级模拟 → 解密常量池
blockscan.py      基本块级模拟（绕过 OLLVM 前置分支）
mkstr.py          movz/movk + strb 现场拼装串还原
trace.py          追踪式反编译（objc shim + 调用序列）
sites.py          符号 / selector / 字符串 → 代码引用点
usage.py          解密串 → 引用函数 的映射表
finddec.py        静态定位解密块（ldrb/strb 密度）
tools/            源码审核与自检：clang_check.py（真 clang + 假 SDK）/ selfcheck.py / makefile_check.py / token_parity_test.py
analysis_*        各类分析产物（见上表）
src/              Theos 重建源码
pseudo/           关键函数伪代码
server/           机器码激活服务端（license_server.py，可跑）
```

