# -*- coding: utf-8 -*-
"""
opensmart/plc_diag.py — S7-200 SMART 事件历史（诊断缓冲）读取（逆向成果实现）

协议依据：docs/diagnostics.md（commL7.dll 反编译）
  经典 S7-300 的 SZL 服务（USERDATA g4）在 S7-200 SMART 上被全部拒绝
  （docs/protocol-map.md 实测），SMART 改用 USERDATA 组 0x48：
    sub=0x18  读事件日志（FUN_100055e0）——「PLC 信息 → 事件历史」数据源
      请求 param = 00 01 12 08 12 48 18 00 00 00 00 00（12B），数据 0a 00 00 00
      应答 payload：count(2B BE) + N × 10B 记录
        记录：[0]=事件码 [1]=原因 [2:8]=BCD 时间 YY MM DD HH MM SS
              [8:10]=致命错误码 BE16
    sub=0x13  读历史位列表（FUN_10012e30，"Read History Bit List"）
      u16 列表，分页续读：应答 param[9]!=0 时取 param[7:9] 作续读令牌

  事件码/原因枚举名取自 commL7.dll 内嵌类型库
  （eCOMMCOMPASS_EVENT_LOG_CODES / REASONS），按声明顺序编号（0 起）。

CLI：
  python plc_diag.py 192.168.1.10 events
  python plc_diag.py 192.168.1.10 history-bits
  python plc_diag.py --selftest
"""
import argparse
import datetime
import struct

from download import DownloadError, _err
from plc_auth import _userdata_err
from plc_clock import _bcd_decode

UD_PARAM_EXT = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x48])   # FUN_100136b0 模板
UD_SUB_EVENT_LOG = 0x18
UD_SUB_HISTORY_BITS = 0x13

# commL7.dll 类型库 eCOMMCOMPASS_EVENT_LOG_CODES（声明顺序）
EVENT_CODES = {
    0: "NO_EVENT", 1: "POWER_UP", 2: "TRANSITION_TO_RUN", 3: "TRANSITION_TO_STOP",
    4: "WARM_RESTART", 5: "POWER_DOWN", 6: "RUN_INHIBIT", 7: "RESET_TO_FACTORY",
    8: "ALARM_EVENT", 9: "FATAL_ERROR",
}
EVENT_CODES_CN = {
    0: "无事件", 1: "上电", 2: "切换到 RUN", 3: "切换到 STOP", 4: "热重启",
    5: "断电", 6: "禁止运行", 7: "恢复出厂", 8: "报警事件", 9: "致命错误",
}
# commL7.dll 类型库 eCOMMCOMPASS_EVENT_LOG_REASONS（声明顺序）
EVENT_REASONS = {
    0: "UNKNOWN", 1: "POWER_ON_ACTION", 2: "COMMUNICATION", 3: "PROGRAM_EXEC",
    4: "SCAN_CNT_LIMIT", 5: "MC_INSERTED", 6: "MISSING_DEVICE", 7: "DEVICE_PARAM",
    8: "FW_UPDATE", 9: "BROWNOUT", 10: "SB_SM_BOARD_FAIL", 11: "WATCHDOG",
    0x11: "COMMUNICATION_CMD",  # 真机实测：通信发起 RUN/STOP 切换
}
EVENT_REASONS_CN = {
    0: "未知", 1: "上电动作", 2: "通信", 3: "程序执行", 4: "扫描次数限制",
    5: "存储卡插入", 6: "设备缺失", 7: "设备参数", 8: "固件更新",
    9: "电源跌落", 10: "SB/SM 板故障", 11: "看门狗",
    0x11: "通信命令",
}


class DiagError(DownloadError):
    """诊断读取失败"""


class SmartDiag:
    """挂在已有 Smart200 连接上使用"""

    def __init__(self, smart):
        self.s7 = smart
        self.c = smart.client

    # ---------- 底层收发 ----------
    def _xfer(self, param, data=b"", stage="?"):
        proto = self.c.protocol
        header = struct.pack(">BBHHHH", 0x32, 0x07, 0, proto._next_sequence(),
                             len(param), len(data))
        pdu = header + param + data
        conn = getattr(self.c, "connection", None)
        try:
            if conn is not None and hasattr(conn, "send_data") and hasattr(conn, "receive_data"):
                # 绕过 snap7 对 USERDATA data_len 的严格校验：
                # SMART sub=0x18 固件在 ff 09 <len> 中只填 0x0002（count 长度），
                # 后续 N×10B 记录裸跟在后，snap7 会抛 "Data item contains trailing bytes"。
                conn.send_data(pdu)
                raw = conn.receive_data()
                if len(raw) < 10 or raw[0] != 0x32:
                    raise DiagError(stage, -1, -1, f"异常 S7 应答头: {raw[:10].hex(' ')}")
                plen, dlen = struct.unpack(">HH", raw[6:10])
                rp = bytes(raw[10:10 + plen])
                rd = bytes(raw[10 + plen:10 + plen + dlen])
                resp = {"raw_parameters": rp, "raw_data": rd, "error_class": 0, "error_code": 0}
                ec, ecode = _userdata_err(resp)
            else:
                resp = self.c._send_receive(pdu)
                ec, ecode = _err(resp)
                if ec == 0 and ecode == 0:
                    ec, ecode = _userdata_err(resp)
        except DiagError:
            raise
        except Exception as e:
            ec, ecode = _err(e)
            resp = None
        if ec != 0 or ecode != 0:
            raise DiagError(stage, ec, ecode)
        return resp or {}

    @staticmethod
    def _ext_param(sub, cont=b"\x00\x00"):
        """组 0x48 参数（12B）：00 01 12 08 12 48 <sub> <续读令牌2B> 00 00 00"""
        return UD_PARAM_EXT + bytes([sub]) + bytes(cont) + bytes(3)

    @staticmethod
    def _payload_of(resp):
        rd = resp.get("raw_data", b"") or b""
        if len(rd) >= 4 and rd[0] == 0xFF and rd[1] == 0x09:
            dlen = struct.unpack(">H", rd[2:4])[0]
            # 真机实证：sub=0x18 固件在 dlen 只写 2（count 长度），N×10B 紧随其后
            if dlen == 2 and len(rd) > 6:
                return bytes(rd[4:])
            return bytes(rd[4:4 + dlen])
        return b""

    # ---------- 事件日志（sub 0x18） ----------
    def read_event_log(self, max_events=256):
        """读事件历史 → [dict(code, reason, time, fatal_code), ...]（新的在前与否未确认）"""
        param = self._ext_param(UD_SUB_EVENT_LOG)
        resp = self._xfer(param, bytes([0x0A, 0, 0, 0]), stage="读事件日志")
        payload = self._payload_of(resp)
        if len(payload) < 2:
            return []
        count = struct.unpack(">H", payload[0:2])[0]
        count = min(count, max_events)
        events = []
        for i in range(count):
            rec = payload[2 + i * 10: 12 + i * 10]
            if len(rec) < 10:
                break
            code, reason = rec[0], rec[1]
            try:
                t = datetime.datetime(
                    2000 + _bcd_decode(rec[2]), _bcd_decode(rec[3]),
                    _bcd_decode(rec[4]), _bcd_decode(rec[5]),
                    _bcd_decode(rec[6]), _bcd_decode(rec[7]))
            except ValueError:
                t = None
            fatal = struct.unpack(">H", rec[8:10])[0]
            events.append({
                "code": code, "reason": reason, "time": t, "fatal_code": fatal,
                "code_name": EVENT_CODES.get(code, f"0x{code:02X}"),
                "reason_name": EVENT_REASONS.get(reason, f"0x{reason:02X}"),
            })
        return events

    # ---------- 历史位列表（sub 0x13，分页） ----------
    def read_history_bits(self, max_words=4096):
        """读历史位列表 → [u16, ...]（每条含义由上位机层解释，详见文档）"""
        words = []
        cont = b"\x00\x00"
        while True:
            param = self._ext_param(UD_SUB_HISTORY_BITS, cont)
            resp = self._xfer(param, bytes([0x0A, 0, 0, 0]), stage="读历史位列表")
            payload = self._payload_of(resp)
            for off in range(0, len(payload) - 1, 2):
                words.append(struct.unpack(">H", payload[off:off + 2])[0])
            rp = resp.get("raw_parameters", b"") or b""
            more = len(rp) >= 12 and rp[9] != 0      # 应答 param[9] = 续读标志
            if not more or len(words) >= max_words:
                break
            cont = bytes(rp[7:9])                    # 续读令牌 = 应答 param[7:9]
        return words[:max_words]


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


def _ack(sub, payload=b"", more=0, cont=b"\x00\x00", eclass=0, ecode=0):
    rp = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x48, sub, cont[0], cont[1],
                more, eclass, ecode])
    rd = b"\xff\x09" + struct.pack(">H", len(payload)) + payload if payload else b""
    return {"raw_parameters": rp, "raw_data": rd, "error_code": 0, "sequence": 1}


def _selftest():
    # --- 1. 事件日志：组包 + 解析 ---
    # 2 条记录：上电(原因=上电动作) + 致命错误(看门狗, fatal=0x0003)
    rec1 = bytes([0x01, 0x01, 0x26, 0x12, 0x13, 0x08, 0x00, 0x00, 0x00, 0x00])
    rec2 = bytes([0x09, 0x0B, 0x26, 0x12, 0x13, 0x09, 0x15, 0x30, 0x00, 0x03])
    payload = struct.pack(">H", 2) + rec1 + rec2
    seen = []

    def responder(pdu):
        seen.append(pdu)
        return _ack(0x18, payload)

    diag = SmartDiag(_FakeSmart(responder))
    events = diag.read_event_log()
    assert len(events) == 2
    assert events[0]["code_name"] == "POWER_UP" and events[0]["reason_name"] == "POWER_ON_ACTION"
    assert events[0]["time"] == datetime.datetime(2026, 12, 13, 8, 0, 0)
    assert events[0]["fatal_code"] == 0
    assert events[1]["code_name"] == "FATAL_ERROR" and events[1]["reason_name"] == "WATCHDOG"
    assert events[1]["fatal_code"] == 3
    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert pdu[1] == 0x07 and plen == 12 and dlen == 4
    assert pdu[10:22] == bytes.fromhex("00011208124818" + "0000000000".replace(" ", "")), \
        pdu[10:22].hex()
    assert pdu[22:26] == bytes([0x0A, 0, 0, 0])
    print(f"[自测] 事件日志 OK: {len(events)} 条, 组包: {pdu.hex()}")
    for e in events:
        print(f"    [{e['time']}] {EVENT_CODES_CN.get(e['code'])} / "
              f"{EVENT_REASONS_CN.get(e['reason'])} / 致命码={e['fatal_code']:#06x}")

    # --- 2. 空日志 + 固件 dlen=2 quirk 回归 ---
    diag2 = SmartDiag(_FakeSmart(lambda pdu: _ack(0x18, b"\x00\x00")))
    assert diag2.read_event_log() == []
    # 模拟真机固件：ff 09 00 02 <count> <N×10B>（dlen 仅写 2，后续记录裸跟）
    quirk_rd = b"\xff\x09\x00\x02" + struct.pack(">H", 2) + rec1 + rec2
    quirk_rp = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x88, 0x18, 0x01, 0, 0, 0, 0])
    diag_q = SmartDiag(_FakeSmart(lambda pdu: {
        "raw_parameters": quirk_rp, "raw_data": quirk_rd, "error_code": 0, "sequence": 1,
    }))
    ev_q = diag_q.read_event_log()
    assert len(ev_q) == 2 and ev_q[1]["fatal_code"] == 3
    print("[自测] 空事件日志 & 固件 dlen=2 quirk OK")

    # --- 3. 历史位列表：两页续读 ---
    page1 = struct.pack(">3H", 0x6300, 0x6301, 0x6302)
    page2 = struct.pack(">2H", 0x6303, 0x6304)
    pages = [(page1, 1, b"\x51\x3A"), (page2, 0, b"\x00\x00")]
    state = {"n": 0}
    seen.clear()

    def responder_paged(pdu):
        seen.append(pdu)
        i = state["n"]
        state["n"] += 1
        pl, m, c = pages[i]
        return _ack(0x13, pl, more=m, cont=c)

    words = SmartDiag(_FakeSmart(responder_paged)).read_history_bits()
    assert words == [0x6300, 0x6301, 0x6302, 0x6303, 0x6304], words
    assert len(seen) == 2, "应翻页一次"
    # 第二帧 param[7:9] 必须等于第一帧应答的续读令牌 51 3A（param 起于 pdu[10]）
    assert seen[1][17:19] == b"\x51\x3A", seen[1].hex()
    assert seen[0][10:22] == bytes.fromhex("000112081248130000000000")
    print("[自测] 历史位列表分页 OK:", [hex(w) for w in words])
    print("plc_diag 自测全部通过 ✓")
    return True


def main():
    ap = argparse.ArgumentParser(
        description="S7-200 SMART 事件历史（诊断缓冲）读取")
    ap.add_argument("ip", nargs="?", help="PLC IP 地址，如 192.168.1.10")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("events", help="读事件历史（PLC 信息对话框同源）")
    sub.add_parser("history-bits", help="读历史位列表（原始 u16，实验性）")
    ap.add_argument("--selftest", action="store_true", help="离线自测（不连 PLC）")
    args = ap.parse_args()

    if args.selftest:
        _selftest()
        return
    if not args.ip or not args.cmd:
        ap.error("需要 ip 与子命令（events/history-bits），或用 --selftest")

    from s7conn import Smart200
    with Smart200(args.ip) as plc:
        diag = SmartDiag(plc)
        if args.cmd == "events":
            events = diag.read_event_log()
            if not events:
                print("（无事件）")
            for i, e in enumerate(events):
                t = f"{e['time']:%Y-%m-%d %H:%M:%S}" if e["time"] else "?time?"
                print(f"[{i:3d}] {t}  {EVENT_CODES_CN.get(e['code'], e['code_name'])}"
                      f" / {EVENT_REASONS_CN.get(e['reason'], e['reason_name'])}"
                      f" / 致命错误码={e['fatal_code']:#06x}"
                      f"  (code={e['code']:#04x} reason={e['reason']:#04x})")
        elif args.cmd == "history-bits":
            words = diag.read_history_bits()
            print(f"历史位 {len(words)} 项: " + " ".join(f"{w:04X}" for w in words))


if __name__ == "__main__":
    main()
