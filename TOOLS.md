# TOOLS.md —— 工具链用法（全部可复跑）

依赖：Python 3.12、`capstone 5.x`、`unicorn 2.x`、`numpy`。
默认样本路径写在每个脚本顶部的 `BIN`，可用 `--bin` 覆盖。

---

## 1. `bb.py` —— Mach-O 解析

```bash
python bb.py info                       # 头/LC/段/节/符号/导入/bind/rebase
python bb.py objc --out objc.json       # 类/方法/ivar/property/selref/classref/cfstring
python bb.py strings --out raw.txt      # 数据段原始可打印串（含未解密密文）
python bb.py xref  --out xref.json      # __text 全部 adrp+add / adrp+ldr 目标
python bb.py dis  0xbf0c28 0xbf0d40     # 反汇编（注释：导入符号 / 字符串 / rebase）
python bb.py func 0xbf0c28              # 按函数边界反汇编
python bb.py find "tv.rexnow.app"       # 找串并列出引用它的指令
```

关键实现点（复用时最容易踩坑的地方）：

* `DYLD_CHAINED_FIXUPS` 必须**同时**解码 bind 与 **rebase**：不解 rebase，`__DATA` 里
  所有 `selref / classref / cstring` 指针都是编码后的乱值，ObjC 与字符串全废。
* `__stubs`（本例 381 个，12 字节一项）要把 `adrp+ldr` 解析成符号，
  否则"某符号被调用多少次"永远是 0。
* relative method list：`entsize` 高位 `0x80000000` 才是相对表；name 偏移指向的是
  `__objc_selrefs` 的**槽**，要再解一次引用。

## 2. `dec.py` —— 解密常量池（核心）

```bash
python dec.py --probe 0x5eec --count 4000000        # 单函数调试，直接打印解出的串
python dec.py --all --shard 0/8 --count 400000 --out shard0.txt
python dec.py --sweepall --shard 0/8 --out sw0.txt  # 扫全部 18118 个函数入口
python dec.py --merge *.txt --out merged.txt        # 合并去重
```

判定规则：模拟后 `__DATA_CONST+__DATA` 相对基线有差异，且差异段是
**整段被改写 + 以 `\0` 结尾**的可打印串 —— 这样能滤掉随机噪声。

## 3. `blockscan.py` —— 基本块级模拟

函数入口常被 OLLVM 不透明谓词改道（走到 `brk #1` 陷阱）。本脚本把每个函数切成
基本块，只跑"块内有 `adrp+add` 指向 `__DATA`"的块，从块首开始模拟。

```bash
python blockscan.py --shard 0/8 --out blk0.txt
```

## 4. `mkstr.py` —— 现场拼装的短串

```bash
python mkstr.py                 # 全量
python mkstr.py 0xbf0c28        # 单函数调试
```

数据流：`movz/movk/mov(orr)` → 立即数；`sub/add` → 栈基址别名；`strb/strh/str/w`
→ 栈槽字节；每次写入后立刻向两侧取 NUL 结尾可打印串（因此同一栈槽复用
`ret1/ret2/ret3/ret4` 五个版本都能抓到）。

## 5. `trace.py` —— 追踪式反编译

```bash
python trace.py 0xbf0c28 --bundle com.example.app --max 300000
```

* 内置最小 Foundation/objc shim：`description` / `hasSuffix:` / `isEqualToString:` /
  `stringWithUTF8String:` / `mainBundle` / `bundleIdentifier` / `UTF8String` / `length` …
* 自动应用 18511 个 rebase（否则 SEL 指针是乱值）。
* 自动跳过"未安装的回调" `blr xN`（xN==0）。
* 遇到 `brk #1`（OLLVM 陷阱）时打印 `pc` 与最后 16 条 PC，用于定位是哪条不透明谓词
  把路径带偏 —— 这也是为什么完整的动态追踪需要先把 `__init_offsets` 里的构造函数跑完
  （它们负责初始化 `__bss` 全局，缺了这些全局，谓词会判成"不可能分支"）。

## 6. `sites.py` / `usage.py` —— 串与代码对齐

```bash
python sites.py syms                # 每个导入符号的引用点数（stub + GOT 都算）
python sites.py sels                # 每个 selector 的引用点数
python sites.py sel "hasSuffix:"    # 某 selector 的调用点 → 所在函数
python sites.py sym _SecItemAdd
python sites.py str "verified"
python usage.py                     # 解密串 → 引用函数（输出 usage_map.txt）
```

## 7. `finddec.py` —— 静态找解密块

统计每个函数里 `ldrb [__data]` / `strb` / 算术指令的密度，输出候选函数列表
（本例 797 个候选，最高的单函数有 6208 对 `ldrb/strb`）。
