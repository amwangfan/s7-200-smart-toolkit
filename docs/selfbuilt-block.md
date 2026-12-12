# 自建 OB1 块的元数据一致性规则（STL → 可下载块）

日期：2026-12-12 · 闭环：progs/sorting.stl → s7asm → opensmart/block.py → out/sorting.ob1.bin
  → tools/ladparse.py 解析 → tools/ladrender.py 渲染 → 与正向产物网络级 diff 一致

> 前置：docs/ladder-format.md §2/§3（词数组=网络边界表、sec2 TLV=POU 目录）的逆向结论。
> 本文档是其**生成方向**的落地：自建块必须让"词数组 / TLV / 代码段"三者严格同构。

---

## 1. 生成规则（全部经 11/212/13 真实块逐字节核验）

### 1.1 网络边界来源
`tools/s7asm.py::assemble_with_bounds(lines)` 返回 `(stream, net_sizes, net_titles)`：
- 按 STL 里的 `// 网络N：标题` 注释切分（与 stl2lad.py 正向路径同规则）；
- `net_sizes[i]` = 网络 i 的指令字节数；注释前的指令归入网络 0。

### 1.2 代码段布局
```
fe 9c 01 4a 82 94 07                        ← 7B 头
MAIN 网络0 … 网络N-1   ed                     ← MEND
d6 00 00 e9                                  ← SBR_0 空 + RET
[d6 00 01 <rec USS_INIT> … d6 00 05 <rec USS_CTRL>]   ← library=True 时嵌入
cd 00 00 e5                                  ← INT_0 空 + RETI
[cd 00 01 <rec USS7> … cd 00 03 <rec USS9>]           ← library=True 时嵌入
```
（库记录按本块头 CRC 种子重新加扰，见 §2.3。）

### 1.3 词数组（sec2 开头，u16LE 连续，累计==代码段长）
| 词 | 值 | 含义 |
|---|---|---|
| w0 | 7 + 网络0字节数 | 7B 代码段头并入 MAIN 首个网络块（空 MAIN 则 w0=7，13_OB1 实测） |
| w1.. | 各网络字节数 | 每网络一词 |
| +1 | 1 | ed (MEND) |
| +2 | 3, 1 | d6 00 00 (SBR_0 标记) + e9 (RET) |
| （库）| 3, 9, …载荷片 | 每库 POU：标记词=3，记录头词=9，载荷按捐块词数组分片 |
| +2 | 3, 1 | cd 00 00 (INT_0 标记) + e5 (RETI) |

### 1.4 TLV POU 目录（词数组之后）
```
tag 0x0a MAIN : <块数 u16LE = 网络数+1（含 MEND 块；空 MAIN=2，13_OB1 实测）>
                <u32 0> <名 cstr(u8长+GB2312)>
tag 0x0b SBR_0: <00> <块数=2> <u32 0> <00> <参数数=00 00> <名> <00 00>
tag 0x0c INT_0: <00> <块数=2> <u32 0> <名> <00 00>          （INT 无参数表）
（库 POUs：tag 0x0b/0x0c 条目原文照搬捐块，含参数表）
tag 0x09      : 库 GUID 绑定（照搬捐块；bare 模式无此项）
tag 0x00      : 01 00 00 00（结尾块，13_OB1 实测）
tag 0x0f      : <count u16LE> + count×542B 模板
                bare=3 个全零模板（13_OB1 形态）；
                library=照搬捐块 11 个模板（含库 POU 保护散列）
```

POU 块数口径（真实块核对）：= 该 POU 在词数组里占的项数（标记+各网络块+RET/记录头+记录片）。
实测值：11_OB1 MAIN=2、SBR_0=14、USS_INIT=28、USS1=6、USS2=4、USS3=7、USS_CTRL=28、
INT_0=2、USS7=6、USS8=34、USS9=15；13_OB1 MAIN=2（空）。

## 2. 闭环验证结果（全部通过）

a. `ladparse out/sorting.ob1.bin` 不再 crash：MAIN 10 网络 == STL 的 网络0..9；
   库 POU 目录名/参数表识别正确（USS_INIT 6 引脚、USS_CTRL 16 引脚）。
b. `ladrender` → out/sorting_from_block.svg（72KB，全部网络+库 POU 占位）。
c. `probe/lad/loopdiff.py out/sorting.ladder.json out/sorting_from_block.json`
   → **10/10 网络 cell(类型/操作数/盒参数值)+vlinks 完全一致**。
   ⚠ 过程中抓到并修复一个正向 bug：stl2lad 对 USS 盒未丢弃 STL 首参（EN），
   导致 USS_CTRL 引脚值错位（RUN 误配 L60.0，末参 V0.5 溢出）。修复后正向=反向=汇编真值。
d. 回归：blocks/11_OB1、212_OB1 模型与之前逐字节一致；13_OB1 空壳解析/渲染正常。
e. 自建块自身一致性：词数组 143 词恰好铺满 2752B 代码段；TLV 恰好铺满 sec2 明文；
   8 条库记录按本块种子（0xe7）重加扰后解码回原文 ✓。
f. bare 模式（--bare，不嵌库）：469B 块，词数组 15 词，同样可解析。

## 3. PLC 仍可能拒收/异常的风险点清单

1. **库记录的 V 区基址**（最大风险）：嵌入的 USS 库记录来自 11_OB1 捐块，
   其内部绝对 V 地址按捐块工程分配（VB2427 起）。本工程 USS 分配在 V0 起
   （CALL 参数 V0.0/VB10/VD25…）——**格式合法，但若 PLC 直接执行记录内的库代码，
   运行语义是错的**。仅当目标工程把 USS 库存放在与捐块相同的 V 基址时才安全。
   根治需要按本工程 V 分配重编译库（库全格式类表未齐，见 ladder-format.md §8.2）。
2. **tag 0x0f 模板区的保护散列**：库 POU 条目里带捐块的散列/时间戳类二进制字段，
   PLC 是否校验未知；bare 模式的全零模板有 13_OB1 实证背书。
3. **sec2 头 tag（06/92/93）语义未定性**：沿用 13_OB1 的 06 00（已实证被接受）。
4. **块头时间戳**：用 s7_timestamps() 生成（格式已逆向）；PLC 不校验内容，
   但 [16:28] 全零也曾被接受（make_empty_block 实证）。
5. **bare 模式下 CALL USS_***：目录无库 POU → PLC 很可能报"调用未定义子程序"拒收
   （或未定义行为）；故 build_ob1.py 检测到 fe 23 时默认嵌入库。
6. **多 POU 用户程序**：当前生成器只支持 MAIN（SBR/INT 用户代码的网络边界
   需在 STL 里显式给标记行，生成规则已预留，未实现）。
7. 词数组无计数前缀（"累计==代码段长"自封）是逆向实证规则；若 PLC 侧
   `FUN_10022b12` 实际依赖显式计数，极端块可能有风险——两个真实块+13 空壳均吻合，
   工程上可信。
```
