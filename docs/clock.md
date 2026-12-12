# S7-200 SMART 时钟读写与运行模式

依据：`commL7.dll` 反编译。实现：`src/plc_clock.py`。

## 结论

时钟走 **USERDATA 时间组**（param[5]=0x47），COM 方法 `GetClockData` /
`SetClockData` / `GetDSTStatus` / `SetDSTStatus`（commL7.dll 类型库）。
BCD 编码，星期 1=周日 … 7=周六（日志器含 "Sunday".."Saturday" 字符串表，
VA 0x2fa50 起）。

## 读时钟（FUN_10012130 @ 10012130，sub=1）

```
请求: param = 00 01 12 04 11 47 01 00  (plen=8)
      data  = 0a 00 00 00              (dlen=4)
应答: resp param 12B（错误字在 param[10]/[11]）
      resp data = ff 09 <len16> <payload>
```

payload 布局（响应缓冲绝对偏移证据：0x10be 起）：

| payload 偏移 | 含义 |
|---|---|
| [0] | 保留 |
| [1] | 标志：位 0x20 置位 = 时钟无效/错误（DLL 返回 0xa0180022） |
| [2..7] | BCD：YY MM DD HH MM SS（年=2000+YY） |
| [8] | 保留（0） |
| [9] | 星期（低 4 位，1=周日..7=周六） |

## 设时钟（FUN_100128c0 @ 100128c0，sub=2）

```
请求: param = 00 01 12 04 11 47 02 00  (plen=8)
      data  = ff 09 00 0a + 10B payload  (dlen=0x0e)
payload: [0:2]=00 00, [2:8]=BCD YY MM DD HH MM SS, [8]=00, [9]=星期&0x0f
```

错误码 **DC/01 = 非法时间值**（FUN_1001a8b0 错误表 "Error: Illegal time
value"）。

## 扩展时间 / DST 状态（FUN_10012310 / FUN_10012a40，组 0x48，sub=0x19/0x1a）

- 读：sub=0x19，param 12B（`00 01 12 08 12 48 19 00 00 00 00 00`），
  数据 `0a 00 00 00`。
- 应答 payload 长度 **0x16 或 0x18** 两种布局（DLL 按 len 分支解析）：
  - 公共部分：payload[0:2]=标志（位 0x2000=无效），[2:8]=BCD 时钟，
    [9]&0x0f=星期，[10]=模式字节（疑为 DST/夏令时模式）。
  - 其余字段按 BCD/位域解入一个 0x44 字节结构体（`sCOMMCOMPASS_DST_STATUS`
    / `sCOMMCOMPASS_DST_SYSTEMTIME`，类型库可见字段 `m_sCurrentTime`、
    `m_sConvertToTime`、`m_sConvertFromTime` 等）——**各字段含义未全部确认**。
- 写：sub=0x1a（FUN_10012a40），按模式 0xee/0xff 等两种载荷长度
  （0x1a/0x1c）——未实现，仅记录。

## 运行模式（RUN / STOP）

- 已实测可用：0x28 PI 服务 `P_PROGRAM`（见 docs/protocol-map.md），
  snap7 的 `plc_stop()` / `plc_hot_start()` 即此通道（`s7conn.Smart200.
  stop()/run()`）。**冷启动不支持**。
- commL7 中对应组包点：FUN_10013710 调用点 @14709（rosctrl=1, plen=0x10,
  "P_PROGRAM"）与 @14723（plen=0x14）。
- 另有一个 PI 服务形态 `EP<P/_/D/_/S/_>_`（FUN_1000f780 @ 1000f780，
  名称 "EP" + P/D/S 标志位拼装，疑为扩展模式控制）：**语义未确认，未实现**。
- `GetOpMode`/`SetOpMode`（类型库）在 commL7 内经多层虚表转发
  （FUN_10010d20 → 子对象 vtable+0x1c），本次未追踪到底，**未确认**。

## 未确认项

- sub=0x19 应答中除时钟/星期/模式字节外各字段含义（DST 调整量等）。
- sub=0x1a 写 DST 的完整布局与模式值 0xee/0xff 语义。
- `EP...` PI 服务的准确语义。
- 读时钟 payload[0]、payload[1] 其余位含义。
