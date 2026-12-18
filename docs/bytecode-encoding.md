# S7-200 SMART STL → 字节码 编码规则（逆向结果）

日期：2026-12-12 · 分析对象：Micro/WIN SMART（pkgs/Siemens/STEP 7-MicroWIN SMART/，2019-02 版）
方法：Ghidra 全量反编译 4 个 DLL + 解析指令签名库 s7200.sig + 用真实块样本（11_OB1/212_OB1）逐字节验证

> **核心结论**：指令流编码已被完全破解并**双向验证**——用本规则写的汇编器（src/s7asm.py）
> 重组装 212_OB1 全部 321B 指令流、11_OB1 全部 242B 指令流，与 PLC 上传真值**逐字节一致**。
>
> **2026-12-15 扩展**：指令覆盖从 ~36 个助记符扩到 **160+**（比较/运算/逻辑/移位/转换/字符串/表/
> 时钟/事件/通讯全家族）。新增证据：两块样本的 8+8 条库 POU 加扰记录（`fe 1e 44`，XOR 解扰后
> = 1080 条库指令流）全量反汇编→重汇编**逐字节一致**；课程级程序（含实数比较 LDR>=/AR<=、
> 字/字节比较、MOV 字面量、MOVR、USS 库调用）完整汇编→反汇编→回编一致。
> 重要修正：库记录里的 `fe 19 44 …` 不是"盒定义子段"，就是 **FILL 指令本身**
> （ladder-format.md §4.1/§8.1 的"枚举表"解读作废——那是 `LDD=/OD= LD1, <波特率>` 比较链）。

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

## 3. 指令编码总表

opcode 栏：`XX`=单字节；`fe XX`=双字节扩展；`0..6`=紧凑高4位。
证据栏：sig=s7200.sig 记录；IC="Interface Classes.dll" Format/Decode 函数；样本=在 11/212_OB1
明文区或其 8 条库 POU 记录（解扰后指令流）实测字节。

### 3.1 位逻辑/栈/流程（原有子集）

| STL | 指令ID | opcode | 格式类 | 编码布局 | 证据 |
|---|---|---|---|---|---|
| LD bit | 0x1fe | 紧凑 op**0** | A | `[0:4\|area:3\|bit:3\|addr:6]` 2B | sig+样本 `08 40`=LD SM0.1 |
| LDN bit | 0x201 | 紧凑 op**1** | A | 同上 | sig+样本 |
| A bit | 0x1ff | 紧凑 op**2** | A | 同上 | sig+样本 `21 81`=A I1.6 |
| AN bit | 0x202 | 紧凑 op**3** | A | 同上 | sig+样本 |
| O bit | 0x200 | 紧凑 op**4** | A | 同上 | sig+样本 |
| ON bit | 0x203 | 紧凑 op**5** | A | 同上 | sig+样本 |
| = bit | 0x214 | 紧凑 op**6** | A | 同上 | sig+样本 `64 00`== M0.0 |
| 位逻辑+大地址/L/V区 | 同左 | `80|op` | B | `[80\|op]` + 2/4字节位操作数 | 样本 `86 e0 3c`== L60.0 |
| LDI/LDNI/AI/ANI/OI/ONI/=I | 0x204-0x209/0x215 | 87-8d | B | `[87..8d]` + 位操作数 | sig（仅长格式） |
| EU / ED | 0x20b/0x20d | **e1** / **e2** | C | 单字节 | sig（0x19/0x1a 单元格类型佐证） |
| NOT | 0x20a | **e3** | C | 单字节 | sig+库样本 |
| ALD / OLD | 0x20f/0x210 | **dc** / **dd** | C | 单字节 | sig + compilers.dll GenerateALDInstruction(0x20f) @10027410 |
| LPS / LRD / LPP / LDS | 0x211-0x213/0x21b | **de/df/e0/fd** | C | 单字节 | sig + compilers.dll GenerateLPPInstruction(0x213) @10027c80 |
| AENO | 0x361 | **f7** | C | 单字节 | sig+库样本（USS_CTRL 内多处） |
| S bit,n | 0x216 | **fe 1f** | E | `fe 1f 01 <位2B> 40 <n:1B>` | sig+样本（逐字节验证） |
| R bit,n | 0x218 | **fe 21** | E | 同上 | sig+样本 |
| SI / RI | 0x217/0x219 | **fe 20** / **fe 22** | E | 同上 | sig |
| CALL SBRn | 0x3e9 | **d5** | G | `d5 <POU号:BE16>` | sig+样本 `d5 00 00` |
| CALL 库盒 | 0x3e9 | **fe 23** | J | 见 §5 | 样本 USS_INIT/USS_CTRL 全验证 |
| SBR n | 0x322 | **d6** | G | `d6 <POU号:BE16>` | sig+样本 |
| INT n | 0x2ee | **cd** | G | `cd <nn16>` | sig+13_OB1 |
| JMP n / LBL n | 0x31d/0x31e | **d3** / **d4** | G | `d3 <标号:BE16>` | sig+库样本（`d3 00 63`=JMP 99） |
| RET / CRET | 0x324/0x323 | **e9** / **ea** | C | 单字节 | sig+样本 |
| RETI / CRETI | 0x2ef/0x2f0 | **e5** / **e4** | C | 单字节 | sig+样本；**e4=CRETI（旧版误标 FOR）** |
| MEND | 0x326 | **ed** | C | 单字节 | sig+样本 |
| NOP n | 0x21a | **f0** | F | `f0 <n:1B>`（推断） | sig |
| WDR / ENI / DISI | 0x328/0x2f1/0x2f2 | **a5** / **e7** / **e6** | C | 单字节 | sig；DISI/ENI 库样本实证 |
| STOP / END | 0x327/0x325 | **ec** / **ee** | C | 单字节 | sig |
| FOR INDX,I,F | 0x31b | **fe 16** | E | `fe 16 [INDX][INIT][FINAL]` 逐操作数类型字节 | sig+库样本 `fe 16 c0 44 00 00 44 00 1f`=FOR AC0,0,31 |
| NEXT | 0x31c | **e8** | C | 单字节 | sig+库样本（FOR…NEXT 配对出现） |
| LSCR / SCRT | 0x31f/0x320 | **ca** / **cb** | D | `[op] 0c <S位>`（推断） | sig |
| SCRE / CSCRE | 0x321/0x32b | **cc** / **c5** | C | 单字节 | sig |

### 3.2 比较指令家族（FormatD/I：`[op] [desc] [op0] [op1]`，desc 语义见 §6.1）

实数比较为 fe 前缀 FormatI；其余为单字节 FormatD。desc 半字节：0=地址，4=十进制字面量，
5=十六进制字面量，7=（仅 I 系）REAL 字面量 4B。字面量长度 = 签名尺寸（B=1B, W=2B, D/R=4B）。
证据：库样本 `91 04 8a ef 00`=LDB= VB2799,0（**字节比较字面量仅 1B**）、
`a2 04 e0 01 00 00 04 b0`=LDD= LD1,1200、`c0 04 e0 01 00 00 25 80`=OD= LD1,9600、
`fe 62 07 e0 03 c3 48 00 00`=LDR< LD3,-200.0、`fe 4f de`=LDW<> AC1,AC2；
写侧 compilers.dll ConvertRelational @ 10017590（LD→A/O 变体 0x23a-0x287 switch）。

| 关系 | B(字节) LD/A/O | W(字) LD/A/O | D(双字) LD/A/O | R(实数) LD/A/O |
|---|---|---|---|---|
| = | 91 / 93 / 95 | 90 / 92 / 94 | a2 / b5 / **c0** | fe39 / fe3c / fe3f |
| <> | fe46 / fe49 / fe4c | fe4f / fe52 / fe55 | fe58 / fe5b / fe5e | fe61 / fe64 / fe67 |
| >= | 99 / 9d / a1 | 98 / 9c / a0 | a4 / b7 / c2 | fe3b / fe3e / fe41 |
| <= | 97 / 9b / 9f | 96 / 9a / 9e | a3 / b6 / c1 | fe3a / fe3d / fe40 |
| > | fe48 / fe4b / fe4e | fe51 / fe54 / fe57 | fe5a / fe5d / fe60 | fe63 / fe66 / fe69 |
| < | fe47 / fe4a / fe4d | fe50 / fe53 / fe56 | fe59 / fe5c / fe5f | fe62 / fe65 / fe68 |

字符串比较（推断，样本未出现）：LDS=/AS=/OS= fe80/fe82/fe84，LDS<>/AS<>/OS<> fe81/fe83/fe85。

### 3.3 传送/运算/逻辑/移位/转换（FormatD/I；操作数尺寸见 §9 大表）

| STL | opcode | 格式 | 实证样本 |
|---|---|---|---|
| MOVB/MOVW/MOVD s,d | d8/d9/da | D | `d8 50 80 89 76`=MOVB 16#80,VB2422（hex 字面量 1B+desc 0x50） |
| MOVR s,d | fe38 | I | 真机实证（REAL 字面量=desc 0x70+4B float，`MOVR 100.0, VD210` 硬件运行通过） |
| BIR/BIW | fe71/fe72 | I | sig |
| +I/-I/+D/-D | aa/ac/ab/ad | D | 库样本 `ab 4d 00 00 00 04`=+D 4,AC1（指针自增） |
| MUL/DIV | ae/af | D | sig（IN1=W, IN2=D） |
| \*I//I/\*D//D | fe13/fe14/fe11/fe12 | I | 库样本 `fe 13 4c 00 0a`=\*I 10,AC0 |
| +R/-R/\*R//R | fe32/fe33/fe34/fe35 | I | 库样本 `fe 34 70 43 23 d7 0a e0 03`=\*R 163.84,LD3 |
| INCB/INCW/INCD、DECB/DECW/DECD | f5/b1/b2、f6/b3/b4 | D | 库样本 `b2 dc`=INCD AC1（单操作数，低半字节补 0xc） |
| ANDB/ANDW/ANDD | f1/b8/b9 | D | 库样本 `b8 5c f0 00`=ANDW 16#F000,AC0 |
| ORB/ORW/ORD | f2/ba/bb | D | 库样本 |
| XORB/XORW/XORD | f3/bc/bd | D | 库样本 `bd 00 80 5e 80 33`=XORD VD94,VD51 |
| INVB/INVW/INVD | f4/be/bf | D | sig |
| SRB/SRW/SRD、SLB/SLW/SLD | fe27/fe2d/fe2f、fe28/fe2e/fe30 | E | 真机实证：`fe 2e 00 80 f8 40 04`=SLW VW248,4（FormatI 被 `_INSE` 拒 `0xD2/0x02`，改 FormatE 硬件运算正确） |
| RRB/RRW/RRD、RLB/RLW/RLD | fe25/fe29/fe2b、fe26/fe2a/fe2c | E | 同族 FormatE |
| SHRB DATA,S_BIT,N | fe07 | E | sig（3 操作数，推断） |
| BCDI/IBCD | c8/c9 | D | sig |
| BTI/ITB/ITD/DTI | fe6a/fe6b/fe6c/fe6d | I | 库样本 `fe 6d c0 e0 12`=DTI AC0,LW18、`fe 6c cc`=ITD AC0,AC0 |
| DTR | fe36 | I | 库样本 `fe 36 c0 e0 0b`=DTR AC0,LD11 |
| ROUND/TRUNC | fe43/fe37 | I | 库样本 `fe 43 0c e0 03`=ROUND LD3,AC0 |
| SQRT | fe42 | I | sig |
| SEG | fe31 | I | sig（推断） |
| ATH/HTA | fe0b/fe0c | E | sig（3 操作数，推断） |
| ITA/DTA/RTA | fe6e/fe6f/fe70 | E | sig（3 操作数含 FMT，推断） |
| RTS/DTS/ITS | fe7a/fe7b/fe7c | E | sig（推断） |
| STR/STD/STI | fe86/fe87/fe88 | E | sig（推断） |

### 3.4 块移动/字符串/表/时钟/事件/通讯

| STL | opcode | 格式 | 实证样本 |
|---|---|---|---|
| BMB/BMW/BMD IN,OUT,N | fe17/fe18/fe15 | E | `fe 17 00 80 5a 80 e0 00 40 0f`=BMB VB90,\*AC@LB0,15 |
| BMIR/BMIW | fea6/fea7 | E | sig（推断） |
| FILL IN,OUT,N | fe19 | E | `fe 19 44 00 00 00 e0 09 40 04`=FILL 0,LW9,4（**旧版误认为"盒定义子段"**） |
| SCPY/SCAT/SLEN | fe78/fe79/fe7f | I | sig（推断） |
| SSCPY/SFND/CFND | fe89/fe7d/fe7e | E | sig（推断，≥3 操作数） |
| ATT DATA,TBL | fa | D | sig（推断） |
| LIFO/FIFO TBL,DATA | fb/fc | D | sig（推断） |
| FND=/FND<>/FND>/FND< | fe1a/fe1b/fe1c/fe1d | E | sig（推断） |
| TODR/TODW T | db/d1 | D | sig（推断） |
| TODRX/TODWX | fe93/fe92 | I | sig（推断） |
| ATCH INT,EVNT | ce | D | 库样本 `ce 44 01 1a`=ATCH 1,26（两个 **1 字节** 字面量） |
| DTCH EVNT | cf | D | 库样本 `cf 4c 1a`=DTCH 26（单操作数+补码 0xc） |
| CEVNT | fe8e | I | sig（推断） |
| XMT/RCV TBL,PORT | d2/eb | D | 库样本 `d2 04 80 48 00`=XMT VB72,0 |
| NETR/NETW TBL,PORT | d0/d7 | D | sig（推断） |
| GPA/SPA | fe44/fe45 | I | sig（推断） |
| GET/PUT/GIP/SIP | fe99/fe9a/fe97/fe98 | I | sig（推断） |
| HDEF HSC,MODE | c3 | D | sig（推断） |
| HSC N | fe0e | I | sig（推断） |
| PLS | fe0d | I | **与 TP 的 sig 记录冲突（见 §10.7）** |
| PID TBL,LOOP | b0 | D | sig（推断） |
| SWAP IN | ef | D | sig（推断） |
| DECO/ENCO | fe09/fe0a | I | sig（推断） |
| DLED/BITIM/CITIM | fe8a/fe8b/fe8c | I | sig（推断） |
| TON Tx,PT / TONR | a6 / a7 | D | `a6 44 <T号:BE16> <PT:BE16>`；PT 允许字地址（desc 40） |
| TOF / TP | fe0f / fe0d | I | `fe 0f 44 …`；FormatI 对 0x359/0x2bd 特判首操作数值语义 |
| CTU / CTUD | a8 / a9 | D | 同 TON（FormatD 特判 0x2bc/0x2be） |
| CTD | fe10 | I | 同 TOF（FormatI 特判 0x2bd） |

完整 636 条指令的 (mnemonic, ID, opcode) 表可由 `s7200.sig` 用 §7 的方法提取；
§9 给出本工具链支持全集的机器可读大表。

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
超出范围（addr>0x1ff 或 area>0xf）→ **4 字节形式**（已实测，库记录 `f6 80 09 74`=V2420.3）：
`[F0|bit:3|addr>>20:1][area:4|addr>>16:4][addr>>8:8][addr:8]`（非位形式无 bit 段）。

### 4.3 字节/字/双字操作数，直接寻址，2 字节

```
字节0 = [area:4 | addr>>8:4]     （addr≤0xfff）
字节1 = addr & 0xff
T/C 字：addr 先 ×2（码9/10）；HC 字：addr 先 ×4（码0xb）
```
验证：`VB20`→`80 14`；`VW22`→`80 16`；`VD24`→`80 18`。
更大地址（addr>0xfff）→ 4 字节形式（同上，addr 20bit，无 bit 段）。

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

## 6. FormatD/I 的描述子字节（desc）——全指令通用

`[op] [desc:1B] [op0] [op1]`；desc 每 4bit 描述一个操作数（高=op0，低=op1）。
写侧：FormatD @ IClasses 100067ee / FormatI @ 1000d3e1；读侧：DecodeD @ 10008a49 / DecodeI @ 1000d422。

| 半字节 | D 系（单字节 op） | I 系（fe op） |
|---|---|---|
| 0 | 直接地址（2B/4B 自描述） | 同左 |
| 4 | 字面量（auto INT/UINT，十进制显示） | 同左 |
| 5 | 字面量 HEX（`16#…` 显示） | 同左 |
| 6 | 字面量 type6（`2#…` 显示） | 同左 |
| 7 | **mode1 间接指针 4B** `[area:5\|0\|addr:24]` | **REAL 字面量 4B float** |
| 8 | \*AC 带操作数（2B/4B 地址） | 同左 |
| 9/a/b | \*AC1/\*AC2/\*AC3（无操作数字节） | 同左 |
| c/d/e/f | AC0..AC3（无操作数字节） | 同左 |

- **字面量字节数 = 签名声明的操作数尺寸**（B→1B, W→2B, D→4B, R→4B float），不由 desc 决定
  （DecodeOperand @10008f12：literal 分支按 CLiteralOperand.size 读 1/2/4B）。
  实证：`91 04 8a ef 00`（LDB= 字面量 1B）vs `a2 04 e0 01 00 00 04 b0`（LDD= 字面量 4B）。
- **单操作数指令低半字节补 0xc**（FormatD/FormatI 的 else 分支）；因此低半字节 0xc 在
  单操作数指令里是"缺省"而非 AC0——反汇编按指令操作数 arity 区分显示（字节数不受影响）。
- TON/TONR/CTU/CTUD（0x357/0x358/0x2bc/0x2be）与 TOF/CTD（0x359/0x2bd）的 op0
  （定时器/计数器号）被 FormatD/FormatI 强制为值语义（nib 4）——即使写的是地址形式。
  ATCH（0x2f3）的 INT 号同理会按值处理。
- `TON T37,10` = `a6 44 00 25 00 0a`；`ATCH 1,26` = `ce 44 01 1a`（ATCH 两参数均为字节尺寸）。

### 6.1 FormatE 类型字节（FormatE @10004b6f / DecodeE @10005fb0）

S/SI/R/RI、BMB/BMW/BMD、FILL、FOR 等使用：`fe op ([类型字节][操作数值])*`，操作数个数取签名数。

| 类型字节 | 含义 |
|---|---|
| 00 | 非位地址（B/W/D 由签名定） |
| 01 | 位地址 |
| 40/44/48 | 字面量 1B/2B/4B（auto） |
| 50/54/58 | 字面量 HEX 1B/2B/4B |
| 60/64/68 | 字面量 type6 |
| 70/74/78 | 字面量 REAL |
| 80 | \*AC 带操作数 |
| 90/a0/b0 | \*AC1/2/3（无操作数字节） |
| c0/d0/e0/f0 | AC0..AC3（无操作数字节） |

实证：`fe 17 00 80 5a 80 e0 00 40 0f` = BMB VB90,*AC@LB0,15；
`fe 19 44 00 00 00 e0 09 40 04` = FILL 0,LW9,4；`fe 16 c0 44 00 00 44 00 1f` = FOR AC0,0,31。

### 6.2 mode1 间接指针（*&Vn，D 系半字节 7）

4 字节：`[area:5|0|..][addr:24]`（DecodeOperand @10008f12 mode1 分支）。
实证：`da 7d 08 00 00 6a` = MOVD *&V106,AC1（212_OB1 库记录；11 版为 *&V2478，Δ=2372 恒定）。
位间接另有 7B 扩展形式（`b0&0xf1==0xf1` 且次字节 `&0xc0==0xc0`），未实测。

## 6.3 定时器/计数器

PT/PV 单位由时基决定（T37-63/101-255 = 100ms），编码里就是原始数字。
PT 允许字地址形式（desc 低半字节 0）。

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
| src/s7dec.py 反汇编 212_OB1 | 0x07-0x143 全部 55 条指令干净解出（MAIN+SBR_0），无垃圾字节 |
| src/s7dec.py 反汇编 11_OB1 | 0x07-0xf6 全部干净解出（MAIN=LD SM0.0;CALL 0;MEND + SBR 传送带程序 + RET + d6 0001）|
| src/s7asm.py 重组装 212_OB1 指令流 | **321B 逐字节一致**（含 USS_INIT/USS_CTRL 全部参数）|
| src/s7asm.py 重组装 11_OB1 指令流 | **242B 逐字节一致**（至 fe 1e 44 前）|
| s7asm 编码 doc 版分拣程序（含 TOF/EU/S/R/TON/CALL） | 181B，抽查 LD/A/O/=/S/R/TON/TOF/CALL 全部符合规则 |
| 13_OB1 空壳 | 代码段 = 7B头 + `ed`(MEND) + `d6 00 00` + `e9` + `cd 00 00` + `e5` + `06 00 b1 06 00 00` + zlib(POU目录,1163B) ✓ 几乎无指令 |
| **2026-12-15 扩展后** | |
| 11/212_OB1 各 8 条库 POU 记录（解扰后共 1080 条指令流） | 全量反汇编零 unknown，末条精确落在记录尾（RET/RETI） |
| 库记录 1080 条指令 反汇编→s7asm 重编码 | **1080/1080 逐字节一致** |
| 课程级程序（981 行 STL：字/字节/实数比较、MOV 字面量、MOVR、TON、USS 库调用） | 完整汇编 2969B → 反汇编 981 条 → 回编一致 |
| stl2lad 渲染该课程 MAIN | 正常出 SVG（修复了比较指令引起的空栈崩溃，见 stl2lad 变更说明） |

## 9. 机器可读 opcode 速查大表（移植用）

格式类：A=紧凑位逻辑 B=80|op+位 C=单字节 D=op+desc+操作数 E=fe op+逐操作数类型字节
F=op+u8 G=op+u16BE H=op+u32BE I=fe op+desc+操作数 J=fe 23 盒调用。
操作数尺寸：位/B/W/D/R(R=4B float)。"实证"列：样本=真机块/库记录实测；课程=课程程序用到；空=按 sig/语义推断。

生成方式：`python3 - <<'EOF' … import s7dec; …`（表由 src/s7dec.py 的 OPC/OPC_FE/SIG 直接导出，
与实现同源，不会漂移）。

| opcode | STL | 格式 | 操作数尺寸 | 实证 |
|---|---|---|---|---|
| 90 | LDW= | D | W,W | 样本 |
| 91 | LDB= | D | B,B | 样本 |
| 92 | AW= | D | W,W | 样本 |
| 93 | AB= | D | B,B | 样本 |
| 94 | OW= | D | W,W | 样本 |
| 95 | OB= | D | B,B | 样本 |
| 96 | LDW<= | D | W,W |  |
| 97 | LDB<= | D | B,B |  |
| 98 | LDW>= | D | W,W | 课程 |
| 99 | LDB>= | D | B,B | 样本 |
| 9a | AW<= | D | W,W | 课程 |
| 9b | AB<= | D | B,B | 样本 |
| 9c | AW>= | D | W,W |  |
| 9d | AB>= | D | B,B |  |
| 9e | OW<= | D | W,W |  |
| 9f | OB<= | D | B,B |  |
| a0 | OW>= | D | W,W |  |
| a1 | OB>= | D | B,B |  |
| a2 | LDD= | D | D,D | 样本 |
| a3 | LDD<= | D | D,D |  |
| a4 | LDD>= | D | D,D | 样本 |
| a5 | WDR | C |  |  |
| a6 | TON | D | W,W | 样本 |
| a7 | TONR | D | W,W |  |
| a8 | CTU | D | W,W |  |
| a9 | CTUD | D | W,W |  |
| aa | +I | D | W,W | 样本 |
| ab | +D | D | D,D | 样本 |
| ac | -I | D | W,W | 样本 |
| ad | -D | D | D,D | 样本 |
| ae | MUL | D | W,D | 样本 |
| af | DIV | D | W,D | 样本 |
| b0 | PID | D | B,B |  |
| b1 | INCW | D | W |  |
| b2 | INCD | D | D | 样本 |
| b3 | DECW | D | W |  |
| b4 | DECD | D | D |  |
| b5 | AD= | D | D,D | 样本 |
| b6 | AD<= | D | D,D |  |
| b7 | AD>= | D | D,D |  |
| b8 | ANDW | D | W,W | 样本 |
| b9 | ANDD | D | D,D | 样本 |
| ba | ORW | D | W,W |  |
| bb | ORD | D | D,D |  |
| bc | XORW | D | W,W | 样本 |
| bd | XORD | D | D,D | 样本 |
| be | INVW | D | W |  |
| bf | INVD | D | D |  |
| c0 | OD= | D | D,D | 样本 |
| c1 | OD<= | D | D,D |  |
| c2 | OD>= | D | D,D |  |
| c3 | HDEF | D | B,B |  |
| c5 | CSCRE | C |  |  |
| c8 | BCDI | D | W,W |  |
| c9 | IBCD | D | W,W |  |
| ca | LSCR | D | 位 |  |
| cb | SCRT | D | 位 |  |
| cc | SCRE | C |  |  |
| cd | INT | G |  |  |
| ce | ATCH | D | B,B | 样本 |
| cf | DTCH | D | B | 样本 |
| d0 | NETR | D | B,B |  |
| d1 | TODW | D | B |  |
| d2 | XMT | D | B,B | 样本 |
| d3 | JMP | G |  | 样本 |
| d4 | LBL | G |  | 样本 |
| d5 | CALL | G |  | 样本 |
| d6 | SBR | G |  | 样本 |
| d7 | NETW | D | B,B |  |
| d8 | MOVB | D | B,B | 样本 |
| d9 | MOVW | D | W,W | 样本 |
| da | MOVD | D | D,D | 样本 |
| db | TODR | D | B |  |
| dc | ALD | C |  | 样本 |
| dd | OLD | C |  | 样本 |
| de | LPS | C |  | 样本 |
| df | LRD | C |  | 样本 |
| e0 | LPP | C |  | 样本 |
| e1 | EU | C |  | 样本 |
| e2 | ED | C |  | 样本 |
| e3 | NOT | C |  | 样本 |
| e4 | CRETI | C |  | 样本 |
| e5 | RETI | C |  | 样本 |
| e6 | DISI | C |  | 样本 |
| e7 | ENI | C |  | 样本 |
| e8 | NEXT | C |  | 样本 |
| e9 | RET | C |  | 样本 |
| ea | CRET | C |  | 样本 |
| eb | RCV | D | B,B | 样本 |
| ec | STOP | C |  | 样本 |
| ed | MEND | C |  | 样本 |
| ee | END | C |  |  |
| ef | SWAP | D | W |  |
| f0 | NOP | F |  |  |
| f1 | ANDB | D | B,B | 样本 |
| f2 | ORB | D | B,B | 样本 |
| f3 | XORB | D | B,B | 样本 |
| f4 | INVB | D | B |  |
| f5 | INCB | D | B | 样本 |
| f6 | DECB | D | B | 样本 |
| f7 | AENO | C |  | 样本 |
| fa | ATT | D | W,W |  |
| fb | LIFO | D | W,W |  |
| fc | FIFO | D | W,W |  |
| fd | LDS | C |  | 样本 |
| fe07 | SHRB | E | 位,位,B |  |
| fe09 | DECO | I | B,W |  |
| fe0a | ENCO | I | W,B |  |
| fe0b | ATH | E | B,B,B |  |
| fe0c | HTA | E | B,B,B |  |
| fe0d | TP | I | W,W |  |
| fe0e | HSC | I | B |  |
| fe0f | TOF | I | W,W |  |
| fe10 | CTD | I | W,W |  |
| fe11 | \*D | I | D,D |  |
| fe12 | /D | I | D,D |  |
| fe13 | \*I | I | W,W | 样本 |
| fe14 | /I | I | W,W |  |
| fe15 | BMD | E | D,D,B |  |
| fe16 | FOR | E | W,W,W | 样本 |
| fe17 | BMB | E | B,B,B | 样本 |
| fe18 | BMW | E | W,W,B |  |
| fe19 | FILL | E | W,W,B | 样本 |
| fe1a | FND= | E | W,W,W |  |
| fe1b | FND<> | E | W,W,W |  |
| fe1c | FND> | E | W,W,W |  |
| fe1d | FND< | E | W,W,W |  |
| fe1f | S | E | 位,B | 样本 |
| fe20 | SI | E | 位,B |  |
| fe21 | R | E | 位,B | 样本 |
| fe22 | RI | E | 位,B |  |
| fe23 | CALL | J |  | 样本 |
| fe25 | RRB | E | B,B |  |
| fe26 | RLB | E | B,B |  |
| fe27 | SRB | E | B,B |  |
| fe28 | SLB | E | B,B |  |
| fe29 | RRW | E | W,B |  |
| fe2a | RLW | E | W,B |  |
| fe2b | RRD | E | D,B |  |
| fe2c | RLD | E | D,B |  |
| fe2d | SRW | E | W,B |  |
| fe2e | SLW | E | W,B | 真机 |
| fe2f | SRD | E | D,B | 样本 |
| fe30 | SLD | E | D,B |  |
| fe31 | SEG | I | B,B |  |
| fe32 | +R | I | R,R | 真机 |
| fe33 | -R | I | R,R |  |
| fe34 | \*R | I | R,R | 样本 |
| fe35 | /R | I | R,R | 样本 |
| fe36 | DTR | I | D,D | 真机 |
| fe37 | TRUNC | I | R,D |  |
| fe38 | MOVR | I | R,D | 真机 |
| fe39 | LDR= | I | R,R |  |
| fe3a | LDR<= | I | R,R |  |
| fe3b | LDR>= | I | R,R | 真机 |
| fe3c | AR= | I | R,R |  |
| fe3d | AR<= | I | R,R | 真机 |
| fe3e | AR>= | I | R,R |  |
| fe3f | OR= | I | R,R |  |
| fe40 | OR<= | I | R,R |  |
| fe41 | OR>= | I | R,R |  |
| fe42 | SQRT | I | R,D |  |
| fe43 | ROUND | I | R,D | 样本 |
| fe44 | GPA | I | W,W |  |
| fe45 | SPA | I | W,W |  |
| fe46 | LDB<> | I | B,B |  |
| fe47 | LDB< | I | B,B |  |
| fe48 | LDB> | I | B,B | 样本 |
| fe49 | AB<> | I | B,B |  |
| fe4a | AB< | I | B,B |  |
| fe4b | AB> | I | B,B |  |
| fe4c | OB<> | I | B,B |  |
| fe4d | OB< | I | B,B |  |
| fe4e | OB> | I | B,B |  |
| fe4f | LDW<> | I | W,W | 样本 |
| fe50 | LDW< | I | W,W | 课程 |
| fe51 | LDW> | I | W,W |  |
| fe52 | AW<> | I | W,W |  |
| fe53 | AW< | I | W,W |  |
| fe54 | AW> | I | W,W |  |
| fe55 | OW<> | I | W,W | 样本 |
| fe56 | OW< | I | W,W |  |
| fe57 | OW> | I | W,W | 课程 |
| fe58 | LDD<> | I | D,D |  |
| fe59 | LDD< | I | D,D |  |
| fe5a | LDD> | I | D,D | 样本 |
| fe5b | AD<> | I | D,D |  |
| fe5c | AD< | I | D,D |  |
| fe5d | AD> | I | D,D |  |
| fe5e | OD<> | I | D,D |  |
| fe5f | OD< | I | D,D |  |
| fe60 | OD> | I | D,D |  |
| fe61 | LDR<> | I | R,R |  |
| fe62 | LDR< | I | R,R | 样本 |
| fe63 | LDR> | I | R,R |  |
| fe64 | AR<> | I | R,R |  |
| fe65 | AR< | I | R,R |  |
| fe66 | AR> | I | R,R |  |
| fe67 | OR<> | I | R,R |  |
| fe68 | OR< | I | R,R |  |
| fe69 | OR> | I | R,R | 样本 |
| fe6a | BTI | I | B,W |  |
| fe6b | ITB | I | W,B |  |
| fe6c | ITD | I | W,D | 样本 |
| fe6d | DTI | I | D,W | 样本 |
| fe6e | ITA | E | W,B,B |  |
| fe6f | DTA | E | D,B,B |  |
| fe70 | RTA | E | R,B,B |  |
| fe71 | BIR | I | B,B |  |
| fe72 | BIW | I | B,W |  |
| fe78 | SCPY | I | B,B |  |
| fe79 | SCAT | I | B,B |  |
| fe7a | RTS | E | B,R,B |  |
| fe7b | DTS | E | B,D,B |  |
| fe7c | ITS | E | B,W,B |  |
| fe7d | SFND | E | B,B,B |  |
| fe7e | CFND | E | B,B,B |  |
| fe7f | SLEN | I | B,B |  |
| fe80 | LDS= | I | B,B |  |
| fe81 | LDS<> | I | B,B |  |
| fe82 | AS= | I | B,B |  |
| fe83 | AS<> | I | B,B |  |
| fe84 | OS= | I | B,B |  |
| fe85 | OS<> | I | B,B |  |
| fe86 | STR | E | R,B,B |  |
| fe87 | STD | E | D,B,B |  |
| fe88 | STI | E | W,B,B |  |
| fe89 | SSCPY | E | B,B,B,B |  |
| fe8a | DLED | I | 位 |  |
| fe8b | BITIM | I | D |  |
| fe8c | CITIM | I | D,D |  |
| fe8e | CEVNT | I | B |  |
| fe92 | TODWX | I | B |  |
| fe93 | TODRX | I | B |  |
| fe97 | GIP | I |  |  |
| fe98 | SIP | I |  |  |
| fe99 | GET | I |  |  |
| fe9a | PUT | I |  |  |
| fea6 | BMIR | E | B,B,B |  |
| fea7 | BMIW | E | B,W,B |  |

## 10. 卡点清单（2026-12-15 更新）

1. ~~**fe 1e 44 尾部 blob 未破解**~~ → **已破解**（见 blob-codec.md）：XOR 加扰（非压缩），
   载荷 = 库 POU 的指令流。本工具链已能解扰并反汇编（ladparse 的 `library_stl` 字段）。
2. **块容器 36B 头的 [16:20] 校验和**算法未解（已排除 crc32/sum32/adler32）——组完整块时的另一个拦路虎。
3. **sig → 格式类（FormatA-J）的映射**：未从 s7200.sig 离线字段直接定位（COM 服务器运行时建表，
   GenerateInstruction @IClasses 100080a3 经 `(sig+0x4c)` 查询）。本扩展的逐指令格式类由
   **库记录实流反推 + FormatD/I/E 读写侧函数交叉验证**确定；冷门指令（未在任何样本出现）若与
   官方行为有出入，需 Micro/WIN 编译一条对应网络取块比对定稿。
4. **POU 标记 `d6 00 01`**：11/212 在用户程序 RET 之后、fe1e44 之前出现；13_OB1 对应位置是
   `cd 00 00 e5`(INT_0+RETI)。疑似"第二个 POU 槽（INT_0 或库空桩）"的标记差异（版本差异），未完全定性。
5. ~~V/L 区 4 字节大地址形式~~ → **已实测**：库记录 `f6 80 09 74` = `V2420.3`（位 4B 形式）、
   `da 7d 08 00 00 6a` = MOVD *&V106,AC1（mode1 间接指针 4B 形式）。编码规则已并入 §4.2/§6.2。
   AC 间接寻址（*ACn、0x600/0x1b80 描述子）已在库记录实测（`*AC1`=desc 9 / 类型字节 0x90 等）。
6. **13_OB1 尾部 `06 00 b1 06 00 00`**：b1 06 00 00=1713 恰等于 13_OB1_full.bin 尺寸，
   疑似"未压缩全长"，06 00 语义未定性。
7. **fe0d 的 TP/PLS 冲突**：s7200.sig 中 fe0d 同时挂着 TP（脉冲定时器，旧 ID 0x1fb，field_n=3）
   与 PLS（脉冲输出，新 ID 0x2c1，field_n=4）两条记录。本工具链按 TP 解码（保持既有行为）；
   PLS 属向导产物（HSC/PWM 不在覆盖目标内），如需 PLS 请按 sig 另行确认。

## 11. stl2lad 崩溃根因记录（2026-12-15 修复）

症状：课程程序 MAIN 在 ladparse.build_tree 抛 `IndexError: pop from empty list`（ALD 处）。
根因：比较指令（LDW<>/LDW=/AB=/LDR>= …，sig LAD 单元格 0xaa-0xc3）在 STL 里是**触点**
（LD 类压栈、A/O 类做与/或），而旧 build_tree 只认位逻辑触点，把比较指令当盒输出，
后续 ALD/OLD 弹栈时栈深不足 → 空栈崩溃。样例网络：`LD M24.4; AN M24.7; LDW<> VW120,+0;
O M25.2; ALD; …`（ALD 需要 2 个栈顶，实际只剩 1 个）。
修复：ladparse.build_tree/split_rungs 按 `^(LD|A|O)([BWDRS])(=|<>|>=|<=|>|<)$` 识别比较触点
（A/O 类在栈空时按 LD 类处理，与编译器对 A Txx 的惯例一致），表达式树叶节点带 cmp 三元组，
layout 产 CMP 单元格（ladrender 绘制比较触点框）。同时给 EU/ED/NOT/ALD/OLD/LPS 加了空栈防御。
