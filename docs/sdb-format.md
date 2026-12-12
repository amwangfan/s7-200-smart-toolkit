# SDB0（系统块）二进制格式（逆向笔记）

数据来源：
- 三台真实 PLC 上传的 SDB0 备份（均 468B；三者配置逐字节相同，仅块头时间戳不同）
- Micro/WIN SMART 安装包反编译：blockbuilder.dll、compilers.dll、Interface Classes.dll
- 社区公开的 Micro/WIN SMART 工程文件格式逆向文档（字段语义旁证，见文末）

## 1. 总体结构

SDB0 套用标准块容器（docs/block-format.md），但**没有元数据段（sec2）**：

```
[0:36)    块头："pp" + 版本 0x13 + 类型 0x0b + 块号 0 + 总长 + 时间戳 12B
          [28:32] = 0（无 sec2）   [32:36] = 配置体长度（样本 = 0x1b0 = 432）
[36:end)  配置体：参数记录序列，原文存放（不压缩、不加扰）
```

证据：三样本实测；块类型码 0x0b=SDB 由 blockbuilder `FUN_1001da0f`（0x1001da0f）
按块头字节 5 分派（08=OB/0a=DB/0b=SDB）实证。

## 2. 参数记录格式

配置体为记录序列。每条记录：

```
普通形式：  [总长度 u8][参数 ID u8][b2 u8][b3 u8][数据 …]
            总长度含 2B 记录头（即总长 = 4 + 数据长）
扩展形式：  [0xff][参数 ID][长度 u16BE][b2][b3][数据 …]，总长 = 长度 + 2
```

证据：Interface Classes `SDBData::SetBlockData`（0x10003fe4）的分派循环：
首字节 0xff 时取 [2:4] 的 u16BE +2 为步长，否则取首字节；随后按字节 1（参数 ID）
switch 分派。写侧同构：各 `SDB*::GetBlockData` 均先写 u16LE `(id<<8)|len`。

记录排列顺序（样本与 Interface Classes `SDBCommon::GetBlockData` 0x100056b9 一致）：

```
03(口0) → 06×6(保持范围) → 02(后台) → 90(启动) → 83(以太网) → 91(密码)
→ 92(数据写入) → a0(CPU) → a2(信号板) → a3..a8(信号模块0-5)
→ c0..c2(运动轴0-2) → b0..b3(含义未确认)
```

参数 ID 表（blockbuilder `FUN_10025de2` 名称转储 + compilers 各
`SDB*::GetParamId` 双重实证）：

| ID | 含义 | 证据（反编译） |
|----|------|----------------|
| 0x02 | 通信后台时间 | SDBBackgroundTime::GetParamId 0x1006d910 |
| 0x03 | 通信口 0 | SDBCommunicationPorts::GetParamId 0x1006d930 |
| 0x06 | 断电保持范围 | SDBRetentiveRanges::GetParamId 0x1006d970 |
| 0x80 | 通信口 1 | 同上（口 1 时返回 0x80） |
| 0x83 | 以太网 | SDBEthernet::GetParamId 0x1006d960 |
| 0x90 | 启动模式 | SDBStartup::GetParamId 0x1006d9a0 |
| 0x91 | 密码/权限 | SDBSecurity::GetParamId 0x1006d980 |
| 0x92 | 数据写入限制 | SDBDataWrite::GetParamId 0x1006d950 |
| 0xa0 | CPU（IO 配置） | SDBCPU::GetParamId 0x1006d920 |
| 0xa2 | 信号板 | SDBSignalBoard::GetParamId 0x1006d990 |
| 0xa3..a8 | 信号模块 0..5 | SDBData::SetBlockData 0x10003fe4 分派 |
| 0xc0..c2 | 运动控制轴 0..2 | 同上（SDBMotionControl::SetBlockData） |
| 0xb0..b3 | **含义未确认**（样本中均为空记录 `04 bX 00 00`；分派器无对应 case） | 样本对比 |

## 3. 通信口 0 记录（ID 0x03，28B）

样本原文：`1c 03 20 00 01 01 01 00 1f 02 03 01 00 00 00 0a 00 0b 00 00 00 64 00 27 00 27 00 01`

| 偏移 | 长度 | 内容 | 证据 |
|------|------|------|------|
| 0 | 2 | `1c 03` = u16LE (0x03<<8)\|0x1c | GetBlockData 0x1000b956 |
| 2..5 | 4 | `20 00 01 01`（常量 0x01010020 LE） | 同上 |
| 6..7 | 2 | `01 00`（常量） | 同上 |
| 8 | 1 | `0x1f`（常量） | 同上 |
| 9 | 1 | **站地址**（样本=2，PPI 默认） | GetBlockData 写 `param_1[0x11]`；SetBlockData 0x100024fa 读字节 9；compilers `SDBCommunicationPorts::GetAddress` 0x1006a1f0 返回 +0x44 |
| 10 | 1 | `0x03`（常量） | GetBlockData |
| 11 | 1 | **波特率代码**（样本=1） | GetBlockData 写 `param_1[0x12]`；SetBlockData 读字节 11（为 0 时归一为 1）；compilers `GetBaudRate` 0x1006b3c0 返回 +0x48 |
| 12 | 1 | 口 0 固定 0（口 1 为另一字段） | GetBlockData |
| 13..16 | 4 | `00 00 0a 00`（常量 0x000a0000 LE） | 同上 |
| 17 | 1 | `0x0b`（常量） | 同上 |
| 18..21 | 4 | `00 00 00 64`（常量 0x64000000 LE） | 同上 |
| 22..25 | 4 | `00 27 00 27`（常量） | 同上 |
| 26..27 | 2 | `00 01`（常量 0x0100 LE） | 同上 |

波特率代码映射：1=9600、2=19200、4=187500（社区文档对工程文件格式的记载；
样本实测代码=1，即 9600；其余代码未在块样本中实证）。

## 4. 断电保持范围记录（ID 0x06，14B × 6 条）

记录：`0e 06 <索引 0..5> 00 <10B 参数>`。写侧：Interface Classes
`SDBRetentiveRanges::GetBlockData` 0x10009025（每条写 u16LE 0x060e + 索引 + 0 +
10B 打包地址）；读侧：`SDBRetentiveRanges::SetBlockData` 0x10007018。

10B 参数（三样本 6 条全部相同：`10 02 00 00 00 01 84 00 00 00`）：

| 偏移 | 长度 | 内容 | 证据 |
|------|------|------|------|
| 0 | 1 | 存储区：0x10=V / 0x20=M / 0x40=T / 0x80=C | 社区文档工程格式；旁证：Interface Classes `SDBMotionControl::SetBlockData`（0x10003e40）中 ADDRESS_STRUCT 区域字段=0x10（V） |
| 1 | 1 | 数据宽度：2=字节 / 4=字 / 8=双字 | 同上（ADDRESS_STRUCT 宽度字段=2） |
| 2:4 | 2 | **元素数 u16BE**（样本=0） | SetBlockData 0x10007018 将记录 +6 处 u16BE 写入 NumberOfElements 数组（GetNumberOfElements 0x10002e0a 实证其位置） |
| 4:6 | 2 | **含义未确认**（样本=00 01；疑似 ADDRESS_STRUCT 首字段） | 样本对比 |
| 6 | 1 | 疑似 S7 协议区域码：V=0x84（样本实证）；M/T/C 按 S7 公开区域码推定为 0x83/0x1d/0x1c（**未实证**） | 样本对比 |
| 7:10 | 3 | 疑似偏移量（样本=0；**未实证**） | 样本对比（默认配置偏移为 0，见社区工程模板） |

默认值对照：社区工程模板默认 6 条均为 V/字节/偏移 0/元素数 0，与样本一致。

## 5. 其余参数记录

### 5.1 通信后台时间（ID 0x02，4B）
`04 02 <百分比> 00`，样本=10。证据：`SDBBackgroundTime::GetBlockData`
0x10003cba（写 u16LE 0x0204 + `param_1[0x10]` + 0）。

### 5.2 启动模式（ID 0x90，6B）
`06 90 <模式> <硬件允许打包> 00 00`，样本=`00 03 00 00`。

| 字段 | 内容 | 证据 |
|------|------|------|
| b2 | CPU 启动模式：样本=0；社区文档对工程格式的记载为 0=STOP / 1=RUN / 2=LAST（块内枚举未直接实证） | `SDBStartup::GetBlockData` 0x10005001 写 `param_1[0x10]`；compilers `GetCPUMode` 0x1006b460（+0x40） |
| b3 | bit0=允许缺少硬件、bit1=允许配置错误（样本=3，均允许） | `SDBStartup::EncodeHardware` 0x1000b70d；`SetAllowMissingHardware` 0x10075d10（+0x44）、`SetAllowConfigErrors` 0x10075d00（+0x48） |

### 5.3 以太网（ID 0x83，96B）
`60 83 <b2=00> <b3=固定IP标志> <4B IP> <4B 掩码> <4B 网关> <80B 站名>`。
样本：IP 192.168.2.1、掩码 255.255.255.0、网关 0.0.0.0、站名全 0、b3=0（非固定）。
证据：`SDBEthernet::GetBlockData` 0x1000bccb（b3 = `param_1[0x10]==1`，随后三个
4B 字段为网络字节序地址，最后 80B 复制自 +0x14）。

### 5.4 密码/权限（ID 0x91，26B）
`1a 91 <b2> <权限等级> <2B> <20B 密码散列区>`，样本=`00 01` + 22B 全 0。
权限等级：1=完全 / 2=读取 / 3=最低 / 4=禁止上载（社区文档），默认 1
（`SDBSecurity::Empty` 0x1000d459 置 +0x44=1）。b2=某布尔标志（样本 0，未确认）。
证据：`SDBSecurity::GetBlockData` 0x1000c7f7。

### 5.5 数据写入限制（ID 0x92，14B）
`0e 92 <b2=限制标志> 00 <10B 打包地址（同 §4 形态）>`，样本与保持范围默认值相同。
对应"限制通信写 V 区"配置。证据：`SDBDataWrite::GetBlockData` 0x100043c2 /
`SetBlockData` 0x10001c26。

### 5.6 CPU 记录（ID 0xa0，118B）——IO 配置

`76 a0 <b2=00> <b3=01> <114B IO 配置>`。IO 配置由 4 个 u16BE 带长度的子记录组成
（`SDBBase::GetIOConfiguration` 0x10006762 = GetIOMapping + GetExpectedConfig
+ GetOutputTable + GetParamSegment）：

```
00 08 <I 基址 u16BE> <Q 基址 u16BE>              IO 映射（8B，GetIOMapping 0x1000975a）
00 1e 01 00 …（30B）                               期望配置（GetExpectedConfig 0x10001b1d）
   其中 [26:28]=数字量输入字节数 u16BE、[28:30]=数字量输出字节数 u16BE
   （样本 00 03/00 02 → 18DI/12DO，即 SR30 机型）
00 08 01 00 <停止模式输出字 u16LE> <DO 状态字节…>  输出表（GetOutputTable 0x10008a03）
00 44 01 00 <DI 参数段> <DO 参数段>                参数段（GetParamSegment 0x1000908e）
   DI 参数段 = 00 02 + 每输入点 2B（00 + 滤波码）
   DO 参数段 = 00 02 + 每输出点 2B（00 + 输出码）
```

输入点滤波码字节（样本=0x07）：bit7=滤波单位（0=ms/1=us）、bit6=脉冲捕捉、
bits5-0=滤波时间码（0x07=6.4ms；完整码表见社区文档：2=0.2、3=0.4、4=0.8、
5=1.6、6=3.2、7=6.4、9=12.8、e=无）。证据：`SDBDigitalInputs::GetParamSegmentBlockData`
0x100015c3（写 0x0200 + 每点 2B）+ 社区文档（工程格式同构）。
DO 输出码样本=0x30（bit4-5=3；含义未完全确认）。

> 注：该记录与机型强相关（样本为 SR30：18DI/12DO）。`sdb_build.py` 默认按样本
> 原样输出；其他机型需自行替换。

### 5.7 尾部空记录（14 × 4B）
`04 a2 00 00`（信号板）+ `04 a3..a8 00 00`（信号模块 0-5）+ `04 c0..c2 00 00`
（运动轴 0-2）+ `04 b0..b3 00 00`（**含义未确认**）。证据：样本 +
`SDBSignalBoard::GetBlockData` 0x10005a92（空配置时写 4B 短记录）。

## 6. 参考资料

- 社区公开逆向文档：wpyoga/s7-200-smart-project-file 的 doc/System Block.md
  （工程文件格式；波特率/启动模式/权限等级/滤波码表等枚举语义来源）
- 本仓库：docs/block-format.md（容器）、docs/blob-codec.md（加扰 codec，SDB 不涉及）
