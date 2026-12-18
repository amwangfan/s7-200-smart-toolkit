# S7-200 SMART 开放工具链（Open Toolkit for S7-200 SMART）

一套**纯 Linux、纯 Python、不依赖任何西门子软件**的 S7-200 SMART PLC 工具链，
以及对 Micro/WIN SMART 私有协议与文件格式的逆向工程文档。

核心能力：**编译（STL→字节码）、组块（OB1/SDB0/DB1）、下载（0xFA 协议）、上传、
RUN/STOP、实时监控、密码鉴权、诊断缓冲、时钟读写、I/Q 强制、在线比较、
反汇编、梯形图重建（块→SVG / STL→SVG）、功率流监控渲染、.smart 工程文件读写、设备发现**。

> Reverse-engineered documentation and an open toolchain for the Siemens
> S7-200 SMART PLC: assemble STL to bytecode, build block images, download to
> the CPU over Ethernet (function code 0xFA), upload blocks, control RUN/STOP,
> monitor process image, and reconstruct ladder diagrams — all without any
> Siemens software. For interoperability research and education.

## 逆向结论速览（全部经真机/真实样本验证）

| 主题 | 结论 | 文档 |
|---|---|---|
| 网口服务面 | 仅 80（网页声明）+102（S7）；S7 子集=数据读写+块上传+P_PROGRAM；**标准块下载 0x1A 不存在** | [protocol-map](docs/protocol-map.md) |
| **下载协议** | **SMART 用功能码 0xFA**（非 0x1A）→ 0xFB 分片推送 → 0xFC 结束 → PI 服务 _INSE 激活 | [download-flow](docs/download-flow-detailed.md) |
| 块容器 | 36B 头（"pp" 签名）+ 代码段 + 元数据段；**头内无内容校验和**，[16:28] 只是双时间戳 | [block-format](docs/block-format.md) / [checksum](docs/checksum-analysis.md) |
| 字节码 | STL 指令→字节码完整编码表（**253 助记符**：位逻辑紧凑 2B、比较/运算/字逻辑/移位/码制/字符串全家族、REAL 字面量、间接指针） | [bytecode-encoding](docs/bytecode-encoding.md) |
| 元数据加扰 | 固定密钥流 XOR（k[i]=(k0+0x29·i)&0xFF，种子=块头 CRC16），可逆双向 | [blob-codec](docs/blob-codec.md) |
| 梯形图 | PLC 块不存坐标；**图形=指令流+网络边界表**，可完整重建为 SVG | [ladder-format](docs/ladder-format.md) |
| 工程文件 | .smart = 头 + 盐 + 口令散列 + zlib 单流；网络/单元格结构已解析 | [smart-format-notes](docs/smart-format-notes.md) |
| **密码鉴权** | USERDATA 质询-应答：HMAC_SHA1(固件内 44B 常量, SHA1(口令‖会话)‖质询)，口令不上线 | [auth](docs/auth.md) |
| **诊断缓冲** | 经典 SZL 被 SMART 固件全拒；事件历史走 USERDATA 组 0x48（10B/条 BCD 时间戳记录） | [diagnostics](docs/diagnostics.md) |
| **时钟** | USERDATA 组 0x47：BCD 读写时钟、星期、扩展/DST 状态 | [clock](docs/clock.md) |
| **强制** | USERDATA 组 0x48 sub=0x0b：S7ANY 地址项强制/解除 I/Q（位强制仅 I/Q） | [force](docs/force.md) |
| **SDB 系统块** | 原文记录序列 [长度][参数ID]…：端口/断电保持/启动/以太网/权限等级等偏移表全解 | [sdb-format](docs/sdb-format.md) |
| **DB 数据块** | Area1=V 区初始值大端镜像 + Area3 zlib 元数据（页记录/标签） | [db-format](docs/db-format.md) |

## 快速开始

```bash
pip install python-snap7 websockets   # 唯一外部依赖（snap7>=3.8 为纯 Python）

# ① 发现设备（PLC 会周期广播 LLDP，含管理 IP）
sudo python3 src/discover.py eth0 192.168.1.0/24

# ② 写程序（STL 语句表）并编译成块
python3 src/build_ob1.py examples/sorting.stl -o sorting.ob1.bin --verify

# ③ 下载到 PLC（自动 STOP→下载→_INSE→回 RUN）
python3 src/download_block.py sorting.ob1.bin --ip 192.168.1.10

# ④ 从 PLC 上传程序并反汇编/画梯形图
python3 src/download_block.py --help     # 上传见 src/upload.py
python3 src/s7dec.py myblocks/OB1.bin    # 反汇编
python3 src/ladparse.py myblocks/OB1.bin # 块→梯形图 JSON 模型→SVG
python3 src/stl2lad.py  examples/sorting.stl   # STL→梯形图 SVG（正向）

# ⑤ 运维四件套（密码鉴权 / 诊断 / 时钟 / 强制）
python3 src/plc_auth.py  192.168.1.10 login --password 123456       # 受保护 CPU 鉴权
python3 src/plc_diag.py  192.168.1.10 events                        # 事件历史
python3 src/plc_clock.py 192.168.1.10 set "2026-12-18 20:00:00"     # 校时（read/run/stop）
python3 src/plc_force.py --yes 192.168.1.10 force Q0.0 1            # 强制（unforce/unforce-all）

# ⑥ 在线比较与功率流监控
python3 src/compare.py   myblocks/OB1.bin --ip 192.168.1.10    # 工程 vs PLC
python3 src/powerflow.py myblocks/OB1.bin --state state.json -o live.svg

# ⑦ SDB/DB 编译（系统配置 / V 区初始值）
python3 src/sdb_build.py station.json -o SDB0.bin
python3 src/db_build.py  init_values.json -o DB1.bin
```

## 目录

```
src/
  s7conn.py        连接、I/Q/M/V 读写、RUN/STOP（TSAP 自动匹配）
  download.py      0xFA 块下载（_DELE→0xFA→0xFB→0xFC→_INSE）
  upload.py        块上传（0x1D/0x1E/0x1F）
  block.py         块镜像组装（词数组/TLV POU 目录/时间戳/加扰全自研）
  s7asm.py         STL→字节码 汇编器
  s7dec.py         字节码→STL 反汇编器
  blob_codec.py    元数据段 codec（XOR 加扰/解扰/记录构造）
  ladparse.py      块→梯形图网络模型（JSON）
  ladrender.py     网络模型→SVG 梯形图
  stl2lad.py       STL→梯形图（正向，无需 PLC）
  smart_parse.py   .smart 工程文件解析
  smart_build.py   .smart 工程文件生成
  discover.py      设备发现（LLDP 监听 + ARP 扫描 + S7 握手探测）
  build_ob1.py     STL→块 一条命令
  download_block.py 块→PLC 一条命令
  compare.py       在线比较（时间戳掩码字节比对 / 反汇编语义 diff）
  powerflow.py     梯形图功率流求值与监控渲染（SVG 高亮能流通路）
  plc_auth.py      CPU 密码鉴权（质询-应答，口令不上线）
  plc_diag.py      诊断缓冲/事件历史读取
  plc_clock.py     时钟读写
  plc_force.py     I/Q 强制表（--yes 显式确认）
  sdb_build.py     SDB0 系统块解析+编译（端口/断电保持/启动/以太网/权限）
  db_build.py      DB1 数据块解析+编译（V 区初始值镜像）
  selftest_sdb_db.py SDB/DB round-trip 自测
examples/
  sorting.stl      物料分拣示例程序（皮带+三气缸+传感器分类）
docs/              全部逆向工程文档（每条结论附证据位置）
```

## 已知边界

- **Q 区不可经通信直写**（SMART 固件限制，物理输出只能由程序驱动）。
  常规做法：下载一个三行的 V→Q 镜像转发程序后，写 VB100/VB101 即驱动 QB0/QB1。
- 库 POU（如 USS 协议库）在块内是加密记录体；自建块可嵌入从已有工程提取的库，
  但库的 V 区基址需与工程分配一致。
- CPU 密码鉴权已实现（plc_auth.py）；权限等级无独立查询服务，只能由错误码间接判定。
  "列出强制表"服务在固件中未发现（官方软件应为本地维护状态）。
- 多 POU（SBR/INT 带代码）组块预留接口未实现，当前支持 MAIN 单 POU。
- SDB 编译覆盖端口/断电保持/启动/以太网/权限等级；信号模块/运动轴记录按默认模板输出。

## 方法与验证

全部结论来自对 Micro/WIN SMART 官方组件（commL7/blockbuilder/compilers 等）
的 Ghidra 静态反编译，并在真实 S7-200 SMART 硬件（含 SR30 / CR40, FW V2.2.1）上完成闭环验证：
- **真机已验证**：0xFA 块下载（官方块回灌与纯自建 OB1 块 `_INSE` 激活并 RUN 执行，12 类指令硬件运算全部通过）、
  0x1D/0x1E/0x1F 块上传、在线字节/语义比较、时钟读写与 RUN/STOP、事件历史读取、
  I/Q/V 强制与解除、无密码 CPU 鉴权握手（`0xD6/0x05` 幂等）；
- **离线验证**：汇编器重组装 1080/1080 条库/用户样本 100% 逐字节一致；SDB0/DB1 round-trip 逐字节一致。

## 法律与免责

本项目为互操作性研究与教学成果，与 Siemens AG 无关，不含任何西门子代码或固件内容。
协议细节仅用于让自有设备与自有软件互通。请遵守当地法律法规与设备保修条款。
下载程序会覆盖 PLC 内既有程序——操作前请先用本工具链上传备份。

## License

[PolyForm Noncommercial 1.0.0](https://polyformproject.org/licenses/noncommercial/1.0.0)
（详见 LICENSE）——允许自由使用、修改、再分发，**禁止商业用途**。
商业授权请联系作者。
