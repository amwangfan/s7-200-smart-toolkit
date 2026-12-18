# S7-200 SMART 诊断缓冲（事件历史）读取

依据：`commL7.dll` 反编译 + `docs/protocol-map.md` 黑盒实测。
实现：`src/plc_diag.py`。

## 结论

**SMART 不支持经典 S7-300 的 SZL 服务**（USERDATA g4 读 SZL 全部拒绝，
见 protocol-map.md）。"PLC 信息 → 事件历史"对话框的数据来自
**USERDATA 组 0x48** 的两个服务：

| sub | 服务 | 反编译函数 | 内容 |
|---|---|---|---|
| 0x18 | 读事件日志 | FUN_100055e0 @ 100055e0 | 带时间戳的事件记录（本工具主用） |
| 0x13 | 读历史位列表 | FUN_10012e30 @ 10012e30 | u16 列表，分页续读（原始） |

commL7.dll 类型库中存在 `sCOMMCOMPASS_EVENT_LOG` 结构（字段
`m_eEventCode` / `m_sEventTime` / `m_eReason` / `m_nFatalErrorCode` /
`m_byOccupied` / `m_byReserved`）与 COM 方法 `GetEventLog`，其字段与
sub=0x18 的 10 字节记录布局一一对应。

## 组 0x48 请求模板（FUN_100136b0 @ 100136b0）

```
param = 00 01 12 08 12 48 <sub> <tok1> <tok2> 00 00 00   （12 字节，plen=0x0c）
data  = 0a 00 00 00                                       （查询态，dlen=4）
```

应答（rosctrl=0x07，10B 头）：

```
resp param = 00 01 12 08 12 48 <sub> <tok1> <tok2> <more> <eclass> <ecode>  (12B)
resp data  = ff 09 <len16BE> <payload>
```

- 错误类/码：param[10]/param[11]（同 auth.md）。
- 分页：`more`=param[9]；续读时令牌 = 应答 param[7:9] 原样回填到
  下一帧请求 param[7:9]（FUN_10012e30 中的 0xcb1/0xcb2 ← 0x10b1/0x10b2）。

## sub=0x18 事件日志记录布局（真机已实证）

真机固件（CPU CR40, FW V2.2.1）实测回包特征：
- **数据项长度字段 quirk**：应答数据区为 `ff 09 00 02 <count:2B BE> <N × 10B 记录>`——
  固件在 `ff 09` 后的 2 字节长度里**只填了 `0x0002`**（即 `count` 自身长度），将后续
  `N × 10B` 事件记录直接裸跟在同一数据段内（S7 头 `dlen` 覆盖全长）。
  标准 S7 解析器（如 python-snap7 `_send_receive`）会报 `Data item contains trailing bytes`，
  因此 `src/plc_diag.py` 通过底层连接直接收发并完整解析 `rd[4:]`。
- **排序**：**最新事件在前**（实测顺序：最近一次上电/切 RUN 在索引 0，更早的启停/断电依次排后）。

payload：`count(2B BE)` + N × 10B 记录，记录从 payload[2] 开始：

| 偏移 | 长度 | 含义 |
|---|---|---|
| +0 | 1 | 事件码 event code |
| +1 | 1 | 原因 reason |
| +2..+7 | 6 | BCD 时间：YY MM DD HH MM SS（年=20xx） |
| +8..+9 | 2 | 致命错误码 BE16（非致命事件为 0） |

反编译证据（FUN_100055e0）：记录字段 → `sCOMMCOMPASS_EVENT_LOG`：
`out+0=rec[0]`（code）、`out+4=rec[1]`（reason）、`out+8..` 按 SYSTEMTIME
布局填 BCD 时间（wYear/wMonth/wDayOfWeek=0/wDay/wHour/wMinute/wSecond/
wMilliseconds=0）、`out+0x18` = BE16（fatal error code）。

## 事件码 / 原因枚举

取自 commL7.dll 类型库 `eCOMMCOMPASS_EVENT_LOG_CODES` /
`eCOMMCOMPASS_EVENT_LOG_REASONS` 的符号名，**按声明顺序从 0 编号**
（顺序推断，数值未在线验证）：

事件码（1/2/3/5 已真机验证）：0=NO_EVENT, 1=POWER_UP, 2=TRANSITION_TO_RUN, 3=TRANSITION_TO_STOP,
4=WARM_RESTART, 5=POWER_DOWN, 6=RUN_INHIBIT, 7=RESET_TO_FACTORY,
8=ALARM_EVENT, 9=FATAL_ERROR

原因：0=UNKNOWN, 1=POWER_ON_ACTION, 2=COMMUNICATION, 3=PROGRAM_EXEC,
4=SCAN_CNT_LIMIT, 5=MC_INSERTED, 6=MISSING_DEVICE, 7=DEVICE_PARAM,
8=FW_UPDATE, 9=BROWNOUT, 10=SB_SM_BOARD_FAIL, 11=WATCHDOG,
**0x11=COMMUNICATION_CMD（真机实测：远程通信发起 RUN/STOP 切换）**

## sub=0x13 历史位列表

- 应答 payload = u16（BE）数组，DLL 将其 byteswap 后按字数组返回
  （FUN_10012e30，缓冲 10000B 上限）。
- 分页协议同上（param[9]=more，param[7:9]=令牌）。
- 每个 u16 的语义由上位机层解释（疑为事件/报警位号），**未确认**；
  在 CPU CR40 FW V2.2.1 实测返回 `0x8001`（当前状态不允许 / 未启用）。

## 备用通道（未实现，仅记录）

FUN_100055e0 的另一分支：当连接参数满足 `param_2>1 && param_3>3` 时，
改用已实现的块上传协议（0x1D/0x1E/0x1F）直接上传块 **`_0D00000A`**
（块类型 0x0D，块号 10）再本地解析 —— 即事件日志在 CPU 内以
"0x0D 类块"形式存储。需要原始日志块时可用 `src/upload.py` 上传
`_0D00000A` 自行解析（FW V2.2.1 不存在此块，返回 `0xD2/0x09`；更高固件待验证）。

## 未确认项

- 其余事件码（4/6/7/8/9）与原因枚举（除 0x00/0x11 外）的精确数值映射。
- 环形缓冲上限（本次真机读出 16 条历史事件）。
- sub=0x13 历史位列表的语义与启用条件。
- 致命错误码（rec[8:10]）的码表（FATAL_ERROR 明细）未提取；
  Res409.dll 资源串中有大量事件文本（"Power up"/"Fatal error"/
  "Scan watchdog timeout" 等），但 资源ID↔事件码 的映射在 UI 层
  （MWSmart.exe），本次未逆向。
