# S7-200 SMART STL → 字节码 编码规则（逆向结果）

日期：2026-12-12 · 分析对象：Micro/WIN SMART（pkgs/Siemens/STEP 7-MicroWIN SMART/，2019-02 版）
方法：Ghidra 全量反编译 4 个 DLL + 解析指令签名库 s7200.sig + 用真实块样本（11_OB1/212_OB1）逐字节验证

> **核心结论**：指令流编码已被完全破解并**双向验证**——用本规则写的汇编器（tools/s7asm.py）
> 重组装 212_OB1 全部 321B 指令流、11_OB1 全部 242B 指令流，与 PLC 上传真值**逐字节一致**。

---

## 1. 编译链路（指令编码发生在哪）

```
STL文本/LAD图
  └─ compilers.dll      MW200StlCompiler::CompileNetwork  (100831f0)
                        MW200LADCompiler::GenerateXxxInstruction (10027410...)
                        → 生成 MWInstruction（指令ID + 操作数对象），指令ID 由
                          签名服务器 g_pISigServer（systemdata.dll → signature.dll + s7200.sig）给出
  └─ systemdata.dll     MWInstruction::Assemble (RVA 287c6) → 虚表 +0x44 取编码器对象
  └─ Interface Classes.dll  CInstruction::GenerateOpCodes (101ca7c0)
                        → 按"格式类"(0..9) 分派到 FormatA..FormatJ 写字节
  └─ blockbuilder.dll   组装块容器/代码段（FUN_10013417 @ 10013417 写代码段头）
```

- 反汇编路径（同一套表的逆向）也找到并核对：
  `CInstruction::DisAssemble → GenerateInstruction (100080a3) → DecodeA..DecodeJ / DecodeOperand (10008f12)`
- 指令签名数据库：`Communications/s7200.sig`（197KB，已解析出 636 条记录，见 §7 提取方法）。

## 2. 代码段（block 的 [36:36+L1) 段）框架

```
[0:2)   fe 9c                 ┐ 固定魔数（blockbuilder FUN_10013417 写入 0xfe9c,0x01,0x4a82 三个BE16）
[2]     01                    │ 校验见 FUN_1001c86c @ 1001c86c：b[2]==1, b[3:5]==4a 82, 版本=b[5]>>4 ≤ 10
[3:5)   4a 82                 │
[5:7)   版本<<12 | 标志        ┘ 样本均为 94 07（版本9, 低12位 0x407）
[7:..)  POU 指令流：MAIN 在前，其后各 SBR/INT：
          MAIN 代码 … ed(MEND)
          d6 <nn16>  SBR n 开始标记；POU 代码 … e9(RET)
          cd <nn16>  INT n 开始标记（13_OB1 实测）；代码 … e5(RETI)
          （11/212 实测尾部出现 d6 00 01，语义见 §10 卡点）
[..]    fe 1e 44 <len16> 00 00 00 01 <压缩 blob>   ← 网络结构/状态数据（§10 卡点，未破解）
        （13_OB1 空壳无此块，尾部为 06 00 <size32> + zlib 的 POU 目录）
```

- 网络之间**无分隔符**：网络边界存在元数据段的偏移表里（CWordArray，见 blockbuilder 10013417 的 `+0x11c`）。
- `00 00` 等不是分隔符，就是 `LD I0.0` 指令本身。

## 3. 指令编码总表（目标子集全部覆盖）

opcode 栏：`XX`=单字节；`fe XX`=双字节扩展；`0..6`=紧凑高4位。
证据栏：sig=s7200.sig 记录；IC="Interface Classes.dll" Format 函数；样本=在 11/212_OB1 实测字节。

| STL | 指令ID | opcode | 格式类 | 编码布局 | 证据 |
|---|---|---|---|---|---|
| LD bit | 0x1fe | 紧凑 op**0** | A | `[0:4\|area:3\|bit:3\|addr:6]` 2B | sig+样本 `08 40`=LD SM0.1 |
| LDN bit | 0x201 | 紧凑 op**1** | A | 同上 | sig+样本 |
| A bit | 0x1ff | 紧凑 op**2** | A | 同上 | sig+样本 `21 81`=A I1.6 |
| AN bit | 0x202 | 紧凑 op**3** | A | 同上 | sig+样本 |
| O bit | 0x200 | 紧凑 op**4** | A | 同上 | sig+样本 |
| ON bit | 0x203 | 紧凑 op**5** | A | 同上 | sig+样本 |
| = bit | 0x214 | 紧凑 op**6** | A | 同上 | sig+样本 `64 00`== M0.0 |
| 位逻辑+大地址/L/V区 | 同左 | `80|op` | B | `[80\|op]` + 2字节位操作数 | 样本 `86 e0 3c`== L60.0 |
| LDI/LDNI/AI/ANI/OI/ONI/=I | 0x204-0x209/0x215 | 87-8d | B | `[87..8d]` + 2字节位操作数 | sig（仅长格式） |
| EU / ED | 0x20b/0x20d | **e1** / **e2** | C | 单字节 | sig（0x19/0x1a 单元格类型佐证） |
| NOT | 0x20a | **e3** | C | 单字节 | sig |
| ALD / OLD | 0x20f/0x210 | **dc** / **dd** | C | 单字节 | sig + compilers.dll GenerateALDInstruction(0x20f) @10027410 |
| LPS / LRD / LPP / LDS | 0x211-0x213/0x21b | **de/df/e0/fd** | C | 单字节 | sig + compilers.dll GenerateLPPInstruction(0x213) @10027c80 |
| S bit,n | 0x216 | **fe 1f** | E | `fe 1f 01 <位2B> 40 <n:1B>` | sig+样本（逐字节验证） |
| R bit,n | 0x218 | **fe 21** | E | 同上 | sig+样本 |
| SI / RI | 0x217/0x219 | **fe 20** / **fe 22** | E | 同上 | sig |
| TON Tx,PT | 0x357 | **a6** | D | `a6 44 <T号:BE16> <PT:BE16>` | sig+样本（7处TON全对上） |
| TONR | 0x358 | **a7** | D | 同上 | sig |
| TOF Tx,PT | 0x359 | **fe 0f** | I | `fe 0f 44 <T号:BE16> <PT:BE16>` | sig+FormatI(0x359 特判) @1000d3e1；未在样本出现 |
| TP | — | **fe 0d** | I | 同TOF | sig |
| MOVB s,d | 0x30c | **d8** | D | `d8 00 <src操作数> <dst操作数>` | sig+FormatD 分析；未在样本出现 |
| MOVW / MOVD | 0x30d/0x30e | **d9** / **da** | D | 同上 | sig |
| MOVR | 0x30f | **fe 38** | I | 类推 | sig |
| CALL SBRn | 0x3e9 | **d5** | G | `d5 <POU号:BE16>` | sig+样本 `d5 00 00`=CALL 传送带 |
| CALL 库盒 | 0x3e9 | **fe 23** | J | 见 §5 | 样本 USS_INIT/USS_CTRL 全验证 |
| SBR n | 0x322 | **d6** | G | `d6 <POU号:BE16>` | sig+样本 |
| INT n | 0x2ee | **cd** | G | `cd <nn16>` | sig+13_OB1 |
| RET / CRET | 0x324/0x323 | **e9** / **ea** | C | 单字节 | sig+样本 |
| RETI | 0x2ef | **e5** | C | 单字节 | sig+13_OB1 |
| MEND | 0x326 | **ed** | C | 单字节 | sig+样本 |
| NOP n | 0x21a | **f0** | F | `f0 <n:1B>`（推断） | sig |
| WDR | 0x328 | **a5** | C | 单字节 | sig |
| ENI / DISI | 0x2f1/0x2f2 | **e7** / **e6** | C | 单字节 | sig |

完整 636 条指令的 (mnemonic, ID, opcode) 表可由 `s7200.sig` 用 §7 的方法提取（/tmp/sig_full.tsv 格式）。

## 4. 操作数编码（CInstruction::FormatOperand @ 100028dd / DecodeOperand @ 10008f12）

### 4.1 面积码（area code）— FormatMemoryArea @ 10001fbe，名称对照 Dump @ 100021fd

| 区 | code | 区 | code |
|---|---|---|---|
| I | 0 | C 位 | 6（字=10，地址×2） |
| Q | 1 | V | 8 |
| M | 2 | HC | 0xb（地址×4） |
| S(SCR) | 3 | AI | 0xc |
| SM | 4 | AQ | 0xd |
| T 位 | 5（字=9，地址×2） | L | 0xe |

原始位标志：I=0x1 Q=0x2 AI=0x4 AQ=0x8 V=0x10 M=0x20 T=0x40 C=0x80 HC=0x100 SM=0x200 SCR=0x400 SD=0x800 AC=0x1000 L=0x2000 SBR=0x20000 INT=0x40000 OB=0x80000。

### 4.2 位操作数（bit），直接寻址，2 字节

```
字节0 = [area:4 | bit:3 | addr>>8:1]      （area≤0xf 且 addr≤0x1ff）
字节1 = addr & 0xff
T/C 位：addr 字段 = 位号>>3，bit = 位号&7（平坦位号，DecodeA @1000d139 的 5/6 区特判）
```
验证：`L63.7`→`ee 3f`；`L60.0`→`e0 3c`；`M4.1`→`22 04`；`V29.0`→`80 1d`；`Q0.0`→`10 00`。
超出范围（addr>0x1ff 或 area>0xf）→ 4 字节形式 `[F0|area>>4][(area&0xf)<<4|addr>>16][addr>>8][addr]`（未实测）。

### 4.3 字节/字/双字操作数，直接寻址，2 字节

```
字节0 = [area:4 | addr>>8:4]     （addr≤0xfff）
字节1 = addr & 0xff
T/C 字：addr 先 ×2（码9/10）；HC 字：addr 先 ×4（码0xb）
```
验证：`VB20`→`80 14`；`VW22`→`80 16`；`VD24`→`80 18`。
更大地址 → 4 字节形式（同上，addr 20bit）。

### 4.4 字面量（FormatOperand 字面量分支）

按签名声明的尺寸：size2(BYTE)→1B；size4(WORD/INT)→2B BE；size8(DWORD/REAL)→4B BE。
验证：`9600`→`00 00 25 80`；`200.0`→`43 48 00 00`；`100.0`→`42 c8 00 00`（本机重组装）。

### 4.5 紧凑格式（FormatA，仅位逻辑 LD/LDN/A/AN/O/ON/=）

```
字节0 = [op:4 | area:3 | bit>>2:1]
字节1 = [(bit&3)<<6 | addr&0x3f]
条件：area ≤ 6（I/Q/M/S/SM/T/C）且 addr ≤ 63；否则退化为 FormatB（`80|op` + 4.2 的 2B 位操作数）
```
验证：`08 00`=LD SM0.0；`08 40`=LD SM0.1；`00 01`=LD I1.0；`2a c5`=A T43（T 平坦位号 43→addr6=5,bit=3）。
T/C 位在紧凑格式同样用平坦位号拆 addr6/bit。

## 5. 盒调用 CALL（FormatJ @ 10008512）—— USS_INIT/USS_CTRL 实测布局

```
fe 23 <N:1B> 03 01 <库函数POU号:BE16>  然后 N-1 个参数，每个：
  <描述子:BE16> <值>
描述子 = 方向 | 类型位 | 0x0001（固定置位）
  方向：IN=0x4000  OUT=0xc000  (INOUT=0x8000, 推断)
  字面量：0x0200 | 尺寸(0x280=1B / 0x300=2B / 0x380=4B) | 类型(0=无, 0x0800=INT, 0x1000=UINT, 0x2000=REAL, 0x2800=STRING+长度)
  地址：尺寸(0=位 / 0x80=B / 0x100=W / 0x180=D) | (0x0600=AC区)
```

实测（212_OB1 @0x29）：
```
fe 23 07 03 01 00 01                      CALL, 7操作数, 库函数#1 = USS_INIT
  42 81 01                                 IN  字节字面量 1        (Mode)
  43 81 00 00 25 80                        IN  双字 9600          (Baud)
  42 81 00                                 IN  字节 0             (Port)
  43 81 00 00 00 08                        IN  双字 8             (Active)
  c0 01 80 1d                              OUT 位 V29.0           (Done)
  c0 81 80 14                              OUT 字节 VB20          (Error)
```
USS_CTRL（#5）同构：5×IN位 + lit8 Drive + lit8 Type + REAL Speed_SP + 8×OUT。
注意：库函数 POU 号（1/5…）是该**工程** POU 目录里 SBR 类条目的序号（本工程：SBR_0/传送带=0,
USS_INIT=1, USS1=2, USS2=3, USS3=4, USS_CTRL=5 —— 与元数据段目录逐一对应）。换工程要重数。
STL 形式的首参数（EN）不进入编码（编译器把它当盒使能端处理）。

## 6. 定时器/计数器（FormatD @ 100067ee / FormatI @ 1000d3e1）

`[op] [描述子1B] [op0] [op1]`；描述子每 4bit 一个操作数：0=地址 4=16位值 5=INT 6=UINT 7=…(AC间接)。
TON/TONR/TOF 的 op0（定时器号）被强制为"值"语义（FormatD 对 id 0x357/0x358 特判；FormatI 对 0x359 特判），
因此 `TON T37,10` = `a6 44 00 25 00 0a`（T 号与 PT 都是 BE16 立即数）。
PT 单位由时基决定（T37-63/101-255 = 100ms），编码里就是原始数字。

## 7. s7200.sig 记录结构（指令签名库， Communications/s7200.sig）

每条指令记录：
```
[9B 头 00 00 00 00 00 01 00 00 00]
[counted-str STL名] [counted-str FBD名]
[指令ID u32] [ptr u32] [n u32] [opcode u32] [LAD单元格类型 u32] [f6 u32] …（后续为参数子记录/重载）
```
- opcode 字段即"写入字节"：紧凑类 = 高4位值(0..6)；单字节类 = 字节本身；扩展类 = 0xfeXX。
- LAD 单元格类型与 wpyoga 文档一致（NO=0x14 NC=0x15 线圈=0x1b S=0x1d R=0x20 EU=0x19 …）。
- 提取脚本见 probe 过程；产出 docs/sig-instructions.tsv（636 条）。
- 指令 ID 与 compilers.dll 的 MWInstruction 常量一致（ALD=0x20f、LPP=0x213 等，交叉印证）。

## 8. 验证记录

| 验证 | 结果 |
|---|---|
| tools/s7dec.py 反汇编 212_OB1 | 0x07-0x143 全部 55 条指令干净解出（MAIN+SBR_0），无垃圾字节 |
| tools/s7dec.py 反汇编 11_OB1 | 0x07-0xf6 全部干净解出（MAIN=LD SM0.0;CALL 0;MEND + SBR 传送带程序 + RET + d6 0001）|
| tools/s7asm.py 重组装 212_OB1 指令流 | **321B 逐字节一致**（含 USS_INIT/USS_CTRL 全部参数）|
| tools/s7asm.py 重组装 11_OB1 指令流 | **242B 逐字节一致**（至 fe 1e 44 前）|
| s7asm 编码 doc 版分拣程序（含 TOF/EU/S/R/TON/CALL） | 181B，抽查 LD/A/O/=/S/R/TON/TOF/CALL 全部符合规则 |
| 13_OB1 空壳 | 代码段 = 7B头 + `ed`(MEND) + `d6 00 00` + `e9` + `cd 00 00` + `e5` + `06 00 b1 06 00 00` + zlib(POU目录,1163B) ✓ 几乎无指令 |

## 9. 文件清单

- `tools/s7asm.py` — STL→字节码汇编器（目标子集全支持：LD/LDN/A/AN/O/ON/=/EU/ED/NOT/ALD/OLD/LPS/LRD/LPP/S/SI/R/RI/TON/TONR/TOF/TP/MOVB/MOVW/MOVD/CALL(直接+USS库)/SBR/INT/RET/CRET/RETI/MEND/NOP/WDR/ENI/DISI）
- `tools/s7dec.py` — 配套的代码段反汇编验证原型
- `probe/roundtrip_212.py` / `probe/roundtrip_11.py` — 逐字节回归验证
- `ghidra-proj/decomp/Interface Classes.dll.full.txt` — 新增的全量反编译（FormatA-J/DecodeA-J 在里面）
- `ghidra-proj/decomp/signature.dll.full.txt` — 签名服务器 COM 实现
- `docs/sig-instructions.tsv` — s7200.sig 全量指令表（636 条: STL名/FBD名/指令ID/opcode/LAD单元格类型）

## 10. 卡点清单

1. **fe 1e 44 尾部 blob 未破解**：网络图形结构/状态数据，经 blockbuilder 内置的自定义位流压缩器（FUN_100056b0 等，固定 Huffman 表 0x10031d1c/0x1003219c，非 zlib/非 deflate，已试 wbits -15/15/31 均失败）压缩。要生成可下载完整块需要逆这个压缩器（blockbuilder.dll 里，工作量大但可行）；纯执行指令流可能可省略/置空，需上设备验证。
2. **块容器 36B 头的 [16:20] 校验和**算法未解（已排除 crc32/sum32/adler32）——组完整块时的另一个拦路虎。
3. **sig → 格式类（FormatA-J）的映射表**没有从 s7200.sig 记录里最终定位到字段（COM 服务器在 signature.dll 里运行时建表，离线静态分析费时）；目标子集的格式类已由样本/语义全部确认，冷门指令若要汇编需再确认其类。
4. **POU 标记 `d6 00 01`**：11/212 在用户程序 RET 之后、fe1e44 之前出现；13_OB1 对应位置是 `cd 00 00 e5`(INT_0+RETI)。疑似"第二个 POU 槽（INT_0 或库空桩）"的标记差异（版本差异），未完全定性。
5. **V/L 区 4 字节大地址形式**（addr>0x1ff/>0xfff）与 AC 间接寻址（*ACn、0x600/0x1b80 描述子）未实测（样本没用到）。
6. **13_OB1 尾部 `06 00 b1 06 00 00`**：b1 06 00 00=1713 恰等于 13_OB1_full.bin 尺寸，疑似"未压缩全长"，06 00 语义未定性。
