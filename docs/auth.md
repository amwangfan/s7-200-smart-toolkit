# S7-200 SMART 密码鉴权协议（auth）

依据：Micro/WIN SMART 通信栈 `commL7.dll`（CommCompassL7）反编译。
实现：`src/plc_auth.py`。

## 结论

CPU 密码鉴权走 **USERDATA（S7 rosctrl=0x07）安全组**，是**质询-应答**机制，
口令本身永不上线。Micro/WIN SMART 侧 COM 方法名为 `Legitimize(szPassword,
lnPasswordSize)` / `ReleaseLegitimization()`（commL7.dll 内嵌类型库）。

## 报文格式

USERDATA 参数模板（`FUN_100136e0` @ commL7.dll:100136e0）：

```
param = 00 01 12 04 11 45 <sub> 00        （8 字节，plen=8）
         └head┘ 04  11  └组5&0x40┘ └子功能┘
```

数据区两种形态（同一模板函数生成）：
- 查询态：`0a 00 00 00`（dlen=4）
- 数据态：`ff 09 <len16BE> <payload>`

| 子功能 | 含义 | 数据区 |
|---|---|---|
| 3 | 请求质询（取会话字+随机数） | 请求 `0a 00 00 00` |
| 4 | 发送应答（20B 摘要） | `ff 09 00 14` + 20B |
| 2 | 释放鉴权（logout） | `0a 00 00 00` |

## 握手时序（FUN_10011130 @ commL7.dll:10011130）

1. 客户端发 sub=3（取质询）。
2. PLC 应答数据区 payload（`ff 09 00 16` + 22B）：
   - `payload[0:2]` = 会话字 session（2 字节，原样使用）
   - `payload[2:22]` = 20 字节随机质询 challenge
3. 客户端计算（同函数内明文调用链）：

   ```
   inner  = SHA1(password || session)              ; thunk_FUN_10002d20
   digest = HMAC_SHA1(key=KEY44,                    ; FUN_10001420 →
                      msg=inner || challenge)       ;  FUN_10001510(HMAC init:
                                                    ;   ipad=0x36/opad=0x5c,
                                                    ;   key>64B 时先 SHA1)
   ```
   - `password` = 用户口令的原始 ASCII 字节（不做填充/大小写处理）
   - `KEY44` = commL7.dll 内 44 字节固定常量（.rdata DAT_10030338）：
     `0009db09 00071455 0006fe3b 0002c26d 000407b7 00013300 0002fa01 0004dc9f 00049ef7 0003b422 0006a1df`
4. 客户端发 sub=4，数据区 `ff 09 00 14` + digest（20B）。
5. 应答无误即视为已授权（DLL 内部对授权计数 +1，`*(param_1+0x14)+=1`）。

释放：发 sub=2，成功后授权计数 -1（FUN_10011420 @ 10011420）。

## 应答与错误判读

USERDATA 应答（rosctrl=0x07，10 字节头）参数区为 12 字节：

```
resp param = 00 01 12 08 12 45 <sub> <seq> ?? ?? <eclass> <ecode>
```

**错误类/错误码在 param[10]/param[11]**（反编译偏移：响应缓冲 +0x14/+0x15，
经 `FUN_10003990` 映射为 HRESULT）。错误文本表 `FUN_1001a8b0` @ 1001a8b0：

| eclass/ecode | 含义 |
|---|---|
| D0/A1 | 需要密码（Password required） |
| D2/41 | 当前保护级别不允许（Protection error） |
| D6/01 | 口令语法错误 |
| D6/02 | 口令错误 |
| D6/03 | 密码已建立 |
| D6/04 | 密码已释放 |
| D6/05 | CPU 中无密码 |

无密码保护时 sub=3 直接回 D6/05 —— 此时一切操作本就不需要鉴权，
`plc_auth.login()` 将其视为成功（幂等）。

## 日志证据

commL7.dll PDU 日志器 `FUN_100197d0`（组号 = param[5]&0x3f，子功能 = param[6]）
case 5（安全组）：sub=1 → "Legitimize Password %s"（字符串 VA 0x10030778），
sub=2 → "Release Password %s"（0x10030790）。sub=1 的老式明文 Legitimize
在当前 DLL 中**没有组包函数**，只有 sub=2/3/4 —— 即 SMART 只实现
质询-应答 + 释放。

## 权限等级

未在 commL7 发现"读取当前权限等级"的独立服务。权限等级本身随系统数据块
（SDB）下载到 CPU（Interface Classes.dll 的 `SDBSecurity`/`HMIProtection`），
在线侧表现为：越权操作统一回 D2/41「当前保护级别不允许」或 D0/A1「需要密码」。
**等级判定只能通过尝试操作后的错误码间接获知**（此点未完全确认）。

## 未确认项

- sub=1（日志中的老式 "Legitimize Password"）在 SMART 固件上是否可用。
- 质询应答 payload[0:1] 之后、session 之前是否还有状态字（当前按 payload[0:2]
  整体为 session 处理，与反编译偏移一致）。
- 口令最大长度：缓冲区 68B，实际策略（Micro/WIN 通常 8 位）未在线验证。
