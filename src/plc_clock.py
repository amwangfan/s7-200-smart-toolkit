# -*- coding: utf-8 -*-
"""
opensmart/plc_clock.py — S7-200 SMART 时钟读写 / DST 状态 / 运行模式（逆向成果实现）

协议依据：docs/clock.md（commL7.dll 反编译）
  USERDATA（rosctrl=0x07）时间组：param = 00 01 12 04 11 47 <sub> 00
    sub=1  读时钟（FUN_10012130）：数据区请求 0a 00 00 00；
           应答 payload[1]&0x20=出错标志, payload[2:8]=BCD YY MM DD HH MM SS,
           payload[9]&0x0f=星期（1=周日 … 7=周六）
    sub=2  设时钟（FUN_100128c0）：数据区 ff 09 00 0a + 10B payload
           （[0:2]=00 00, [2:8]=BCD 六字节, [8]=00, [9]=星期）
  扩展时间/DST 状态（FUN_10012310，组 0x48 sub=0x19）：
           param = 00 01 12 08 12 48 19 …（12B），应答 payload 0x16/0x18 两态，
           含相同时钟字段 + DST 调整等（含义未全部确认，见 docs/clock.md）。
  错误码：DC/01 = 非法时间值（FUN_1001a8b0 错误表）。

  运行模式：RUN/STOP 沿用已实测的 0x28 "P_PROGRAM" PI 服务（snap7
  plc_hot_start/plc_stop，见 s7conn.Smart200.run/stop）。SMART 不支持冷启动。

CLI：
  python plc_clock.py 192.168.1.10 read
  python plc_clock.py 192.168.1.10 set "2026-12-13 10:00:00"   # 缺省=本机当前时间
  python plc_clock.py 192.168.1.10 status    # 扩展时间/DST 状态（实验性）
  python plc_clock.py 192.168.1.10 run|stop
  python plc_clock.py --selftest
"""
import argparse
import datetime
import struct

from download import DownloadError, _err
from plc_auth import _userdata_err, _userdata_payload

UD_PARAM_TIME = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x47])   # 时间组（FUN_100136e0）
UD_SUB_READ = 0x01
UD_SUB_WRITE = 0x02

# 扩展状态组（FUN_100136b0）：00 01 12 08 12 48 <sub> <seq> 00 00 00 00
UD_PARAM_EXT = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x48])
UD_SUB_EXT_READ = 0x19

WEEKDAYS_CN = {1: "周日", 2: "周一", 3: "周二", 4: "周三", 5: "周四", 6: "周五", 7: "周六"}


class ClockError(DownloadError):
    """时钟操作失败"""


def _bcd_decode(b):
    return ((b >> 4) & 0xF) * 10 + (b & 0xF)


def _bcd_encode(v):
    v = int(v)
    if not 0 <= v <= 99:
        raise ValueError(f"BCD 值越界: {v}")
    return ((v // 10) << 4) | (v % 10)


class SmartClock:
    """挂在已有 Smart200 连接上使用"""

    def __init__(self, smart):
        self.s7 = smart
        self.c = smart.client

    # ---------- 底层收发 ----------
    def _xfer(self, param, data=b"", stage="?"):
        proto = self.c.protocol
        header = struct.pack(">BBHHHH", 0x32, 0x07, 0, proto._next_sequence(),
                             len(param), len(data))
        try:
            resp = self.c._send_receive(header + param + data)
            ec, ecode = _err(resp)
            if ec == 0 and ecode == 0:
                ec, ecode = _userdata_err(resp)
        except Exception as e:
            ec, ecode = _err(e)
            resp = None
        if ec != 0 or ecode != 0:
            detail = "非法时间值" if (ec, ecode) == (0xDC, 0x01) else ""
            raise ClockError(stage, ec, ecode, detail)
        return resp or {}

    # ---------- 协议步骤 ----------
    def read_clock(self):
        """读 PLC 时钟 → (datetime, weekday_s7)。weekday_s7: 1=周日..7=周六"""
        param = UD_PARAM_TIME + bytes([UD_SUB_READ, 0x00])
        resp = self._xfer(param, bytes([0x0A, 0, 0, 0]), stage="读时钟")
        payload = _userdata_payload(resp)
        if payload is None or len(payload) < 10:
            raise ClockError("读时钟", 0, 0, f"应答数据区格式不符（payload={payload!r}）")
        if payload[1] & 0x20:                    # resp+0x1b & 0x20 → 0xa0180022
            raise ClockError("读时钟", 0, 0, "PLC 报告时钟无效（payload[1] 位 0x20 置位）")
        year, mon, day = (_bcd_decode(payload[2]), _bcd_decode(payload[3]),
                          _bcd_decode(payload[4]))
        hour, minute, sec = (_bcd_decode(payload[5]), _bcd_decode(payload[6]),
                             _bcd_decode(payload[7]))
        weekday = payload[9] & 0x0F
        dt = datetime.datetime(2000 + year, mon, day, hour, minute, sec)
        return dt, weekday

    def set_clock(self, dt=None, weekday=None):
        """设 PLC 时钟。dt 缺省为本机当前时间；weekday 缺省按日期推算（1=周日）"""
        if dt is None:
            dt = datetime.datetime.now()
        if weekday is None:
            weekday = dt.isoweekday() % 7 + 1    # python 周一=1..周日=7 → S7 周日=1..周六=7
        payload = bytes([
            0x00, 0x00,
            _bcd_encode(dt.year % 100), _bcd_encode(dt.month), _bcd_encode(dt.day),
            _bcd_encode(dt.hour), _bcd_encode(dt.minute), _bcd_encode(dt.second),
            0x00, weekday & 0x0F,
        ])
        data = b"\xff\x09" + struct.pack(">H", len(payload)) + payload
        param = UD_PARAM_TIME + bytes([UD_SUB_WRITE, 0x00])
        self._xfer(param, data, stage="设时钟")
        return True

    def read_status(self):
        """扩展时间/DST 状态读取（组 0x48 sub=0x19，实验性）

        应答 payload 长 0x16 或 0x18：payload[2:8]=BCD 时钟，payload[9]&0x0f=星期，
        payload[10]=模式字节（疑为 DST/运行模式），其余字段含义未确认（原文返回
        0x44 字节结构体，见 docs/clock.md）。
        返回 dict：clock/weekday/mode/raw_payload。
        """
        param = UD_PARAM_EXT + bytes([UD_SUB_EXT_READ, 0x00]) + bytes(4)
        assert len(param) == 12
        resp = self._xfer(param, bytes([0x0A, 0, 0, 0]), stage="读扩展状态")
        payload = _userdata_payload(resp)
        if payload is None or len(payload) < 0x16:
            raise ClockError("读扩展状态", 0, 0,
                             f"应答数据区格式不符（payload={payload!r}）")
        flags = struct.unpack(">H", payload[0:2])[0]
        if flags & 0x2000:                       # 反编译校验位 → 0xa0180022
            raise ClockError("读扩展状态", 0, 0, "PLC 报告状态无效（payload 标志 0x2000）")
        dt = datetime.datetime(
            2000 + _bcd_decode(payload[2]), _bcd_decode(payload[3]),
            _bcd_decode(payload[4]), _bcd_decode(payload[5]),
            _bcd_decode(payload[6]), _bcd_decode(payload[7]))
        return {
            "clock": dt,
            "weekday": payload[9] & 0x0F,
            "mode": payload[10],
            "raw_payload": bytes(payload),
        }


# ================= 离线自测（FakeClient） =================

class _FakeProto:
    def __init__(self):
        self._seq = 0

    def _next_sequence(self):
        self._seq = (self._seq + 1) & 0xFFFF
        return self._seq


class FakeClient:
    pdu_length = 240

    def __init__(self, responder):
        self.protocol = _FakeProto()
        self.sent = []
        self.responder = responder

    def _send_receive(self, pdu, **_):
        self.sent.append(bytes(pdu))
        return self.responder(bytes(pdu))


class _FakeSmart:
    def __init__(self, responder):
        self.client = FakeClient(responder)


def _ack(param5, sub, payload=b"", eclass=0, ecode=0):
    rp = bytes([0x00, 0x01, 0x12, 0x08, 0x12, param5, sub, 0x00, 0, 0, eclass, ecode])
    rd = b"\xff\x09" + struct.pack(">H", len(payload)) + payload if payload else b""
    return {"raw_parameters": rp, "raw_data": rd, "error_code": 0, "sequence": 1}


def _selftest():
    # --- 1. 读时钟：组包 + BCD 解析 ---
    # payload: [0]=00 [1]=00 [2:8]=26 12 13 10 30 59 [8]=00 [9]=07(周六)
    payload = bytes([0x00, 0x00, 0x26, 0x12, 0x13, 0x10, 0x30, 0x59, 0x00, 0x07])
    seen = []

    def responder(pdu):
        seen.append(pdu)
        param = pdu[10:18]
        if param[5] == 0x47 and param[6] == 1:
            return _ack(0x47, 1, payload)
        raise AssertionError("非读时钟请求")

    clk = SmartClock(_FakeSmart(responder))
    dt, wd = clk.read_clock()
    assert dt == datetime.datetime(2026, 12, 13, 10, 30, 59), dt
    assert wd == 7, wd
    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert pdu[1] == 0x07 and plen == 8 and dlen == 4
    assert pdu[10:18] == bytes.fromhex("0001120411470100")
    assert pdu[18:22] == bytes([0x0A, 0, 0, 0])
    print(f"[自测] 读时钟 OK: {dt} {WEEKDAYS_CN[wd]}, 组包: {pdu.hex()}")

    # --- 2. 设时钟：组包逐字节断言 ---
    seen.clear()

    def responder_set(pdu):
        seen.append(pdu)
        return _ack(0x47, 2)

    clk2 = SmartClock(_FakeSmart(responder_set))
    clk2.set_clock(datetime.datetime(2026, 12, 13, 10, 30, 59))   # 2026-12-13 是周日→1
    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert plen == 8 and dlen == 0x0E, f"设时钟 plen/dlen 应为 8/14，实际 {plen}/{dlen}"
    assert pdu[10:18] == bytes.fromhex("0001120411470200")
    expect_data = bytes.fromhex("ff09000a") + bytes(
        [0, 0, 0x26, 0x12, 0x13, 0x10, 0x30, 0x59, 0, 1])   # 周日=1
    assert pdu[18:] == expect_data, f"设时钟数据区错误: {pdu[18:].hex()} != {expect_data.hex()}"
    print("[自测] 设时钟组包 OK:", pdu.hex())

    # --- 3. 读扩展状态（sub 0x19，12B param） ---
    payload_st = bytearray(0x16)
    payload_st[2:8] = bytes([0x26, 0x12, 0x13, 0x10, 0x30, 0x59])
    payload_st[9] = 7
    payload_st[10] = 0x01
    seen.clear()

    def responder_st(pdu):
        seen.append(pdu)
        return _ack(0x48, 0x19, bytes(payload_st))

    st = SmartClock(_FakeSmart(responder_st)).read_status()
    assert st["clock"] == datetime.datetime(2026, 12, 13, 10, 30, 59)
    assert st["weekday"] == 7 and st["mode"] == 1
    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert plen == 12 and dlen == 4
    assert pdu[10:22] == bytes.fromhex("0001120812481" + "90000000000".replace(" ", "")), \
        pdu[10:22].hex()
    assert pdu[22:26] == bytes([0x0A, 0, 0, 0])
    print("[自测] 扩展状态读取 OK:", st["clock"], "mode=", st["mode"])

    # --- 4. 错误路径：时钟无效标志位 + DC/01 ---
    def responder_bad(pdu):
        bad = bytearray(payload)
        bad[1] = 0x20
        return _ack(0x47, 1, bytes(bad))
    try:
        SmartClock(_FakeSmart(responder_bad)).read_clock()
        raise SystemExit("应抛出时钟无效")
    except ClockError as e:
        print("[自测] 时钟无效标志判读 OK:", e)

    def responder_dc(pdu):
        return _ack(0x47, 2, eclass=0xDC, ecode=0x01)
    try:
        SmartClock(_FakeSmart(responder_dc)).set_clock(
            datetime.datetime(2026, 12, 13, 10, 30, 59))
        raise SystemExit("应抛出 ClockError")
    except ClockError as e:
        assert (e.eclass, e.ecode) == (0xDC, 0x01) and "非法时间值" in str(e)
        print("[自测] 非法时间拒绝 (DC/01) OK:", e)

    # --- 5. BCD 编解码回归 ---
    for v in (0, 9, 10, 59, 99):
        assert _bcd_decode(_bcd_encode(v)) == v
    print("[自测] BCD 编解码回归 OK")
    print("plc_clock 自测全部通过 ✓")
    return True


def main():
    ap = argparse.ArgumentParser(
        description="S7-200 SMART 时钟读写 / 扩展状态 / 运行模式")
    ap.add_argument("ip", nargs="?", help="PLC IP 地址，如 192.168.1.10")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("read", help="读 PLC 时钟")
    p_set = sub.add_parser("set", help="设 PLC 时钟（缺省=本机当前时间）")
    p_set.add_argument("time", nargs="?", help='"YYYY-MM-DD HH:MM:SS"')
    sub.add_parser("status", help="读扩展时间/DST 状态（实验性）")
    sub.add_parser("run", help="热启动（RUN）")
    sub.add_parser("stop", help="停止（STOP）")
    ap.add_argument("--selftest", action="store_true", help="离线自测（不连 PLC）")
    args = ap.parse_args()

    if args.selftest:
        _selftest()
        return
    if not args.ip or not args.cmd:
        ap.error("需要 ip 与子命令（read/set/status/run/stop），或用 --selftest")

    from s7conn import Smart200
    with Smart200(args.ip) as plc:
        clk = SmartClock(plc)
        if args.cmd == "read":
            dt, wd = clk.read_clock()
            print(f"PLC 时钟: {dt:%Y-%m-%d %H:%M:%S}  {WEEKDAYS_CN.get(wd, wd)}")
        elif args.cmd == "set":
            dt = (datetime.datetime.strptime(args.time, "%Y-%m-%d %H:%M:%S")
                  if args.time else None)
            clk.set_clock(dt)
            print("✓ 时钟已设置")
        elif args.cmd == "status":
            st = clk.read_status()
            print(f"时钟: {st['clock']:%Y-%m-%d %H:%M:%S}  "
                  f"星期={st['weekday']}  模式={st['mode']:#04x}")
            print(f"原始 payload ({len(st['raw_payload'])}B): {st['raw_payload'].hex()}")
        elif args.cmd == "run":
            plc.run()
            print("✓ RUN（热启动）命令已发送")
        elif args.cmd == "stop":
            plc.stop()
            print("✓ STOP 命令已发送")


if __name__ == "__main__":
    main()
