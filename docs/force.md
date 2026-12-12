# S7-200 SMART 强制（Force / Unforce）

依据：`commL7.dll` 反编译。实现：`src/plc_force.py`。

> ⚠ 强制直接钳制物理 I/O，CLI 必须显式 `--yes`。

## 结论

强制走 **USERDATA 组 0x48**，子功能 0x0b（"Force/Unforce"）。日志器
FUN_100197d0（组号=param[5]&0x3f=8，子功能=param[6]）的 case 8 映射：

| sub-1 (case) | 子功能 sub | 日志名（字符串证据） |
|---|---|---|
| 0x8 | 0x09 | Single/Multi Scan |
| 0xa | **0x0b** | **Force request / Unforce request / Unforce All request** |
| 0xb | 0x0c | Set Output Table [freeze/copy] |
| 0xc | 0x0d | Return port |
| 0xd | 0x0e | Debug Write |
| 0xe | 0x0f | Reset Scan Times |
| 0xf | 0x10 | STL Status Define |
| 0x10 | 0x11 | STL Status Gather |
| 0x11 | 0x12 | Feature List |
| 0x12 | 0x13 | Read History Bit List |
| 0x13 | 0x14 | Write History Bit List |

（组包函数入口经 COM 虚表确认：Force=FUN_1000ff60→mode0，
UnForce=FUN_10010b40→mode1，UnForceAll=FUN_10010b90→mode2，
核心构造器 FUN_100107a0 @ 100107a0。）

## 报文格式

```
请求: param = 00 01 12 08 12 48 0b 00 00 00 00 00   (12B, plen=0x0c)
      data  = ff 09 <len16BE> <mode:1B> <count:1B> <条目…>
```

| mode | 含义 | 条目内容 |
|---|---|---|
| 0 | 强制（Force） | 每条目 10B 地址 + 值字节 |
| 1 | 解除所列（Unforce） | 每条目 10B 地址 |
| 2 | 解除全部（Unforce All） | 无条目（count=0） |

mode=2 时条目循环整体跳过（FUN_100107a0 中 `param_11==2` 分支），
count 字节保持 0。

## 条目（10 字节地址项，FUN_10018f80 @ 10018f80 序列化）

| 字节 | 内容 |
|---|---|
| [0] | 0x10（语法标识） |
| [1] | 类型：1=位 2=字节 4=字 6=双字（S7ANY 传输尺寸；commL8 映射函数 @~10010900：位/1B/2B/4B→1/2/4/6） |
| [2:4] | BE16 长度/元素数（本工具单点=1；**该字段语义未在线验证**） |
| [4:6] | BE16 DB 号（V 区=1，其余=0；反编译：`(area==0x84)<<8`） |
| [6] | 区码：0x81=I 0x82=Q 0x83=M 0x84=V(DB1) |
| [7] | 0 |
| [8:10] | 位条目：BE16(字节地址<<3 \| 位号)；非位：BE16(字节地址<<3)。区码 0x1e/0x1f/0x20（定时器/计数器等）为 24 位 plain 地址——本工具不支持 |

值序列化（FUN_1000fd50 @ 1000fd50，按类型分支）：
- 类型 1/2/3：原样 N 字节
- 类型 4/5：每字 BE16（小端→大端交换）
- 类型 6/7/8/0x20：每双字 BE32

本工具单点：位/字节=1B 原样，字=BE16，双字=BE32。

## 校验规则（FUN_100037a0 @ 100037a0 / FUN_10019060 @ 10019060）

- 位强制（type=1）**只允许 I/Q 区**；M(0x83)/V(0x84) 位强制 → 0xa0188036。
- 区码 3/4/5/6/7/0x1e/0x1f/0x20（模拟量、定时器、计数器等）不可强制
  → 0xa018001a / 0xa018001b。
- mode=3（Set Output Table）要求所有条目区码=0x82（Q），否则 0xa018001a。

## 应答

- 常规：param[10]/[11] 错误类/码（同 auth.md）。
- 条目级：应答数据 payload = 每条目 1B 结果（FUN_10019120 @ 10019120）：
  **0xFF=成功**；1/3/5/6/7/10 → 0xa018001e/19/1a/1b/1d/1c
  （非法/条目无效/区不可强制/类型不支持/超上限/越界，文案为反推，未在线验证）。
  DLL 会逐条扫描并在首个非 0xFF 处停止上报。

## Set Output Table（sub=0x0c，未实现）

FUN_10010bf0：先 mode=3（sub=0x0c，标志字节=0）再 mode=5（sub=0x0c，
标志字节=2）两连发 —— 对应日志 "Set Output Table (freeze)" 与 "(copy)"，
即把强制表冻结/拷贝进输出映像。用途与细节**未确认**，本工具未实现。

## 列出强制点

**未找到**读取当前强制表的服务（commL7 日志串中无对应项；Micro/WIN
SMART 界面的强制状态显示疑由状态监控/STL Status 通道间接获得）。
`force list` 功能未实现，**未确认**。

## 未确认项汇总

- 条目 [2:4] 长度字段语义（单点=1 为 S7ANY 惯例推断）。
- 条目结果码 1/3/5/6/7/10 的精确文案。
- Set Output Table（sub=0x0c）的完整语义。
- 单次强制条目数量上限（DLL 侧按 PDU 余量分页，循环里按
  `0x34` 偏移累加；实测上限未验证）。
