# -*- coding: utf-8 -*-
"""
opensmart/plc_force.py — S7-200 SMART 强制（Force）/解除强制（逆向成果实现）

⚠ 安全警告：强制会直接驱动/钳制物理 I/O，可能导致设备误动作。
  本工具仅在用户显式确认（--yes）后下发；请确保了解现场风险。

协议依据：docs/force.md（commL7.dll 反编译 FUN_100107a0 等）
  USERDATA 组 0x48，param = 00 01 12 08 12 48 <sub> 00 00 00 00 00（12B）
    sub=0x0b  强制/解除（"Force/Unforce"，日志器 FUN_1001bd30）
    sub=0x0c  设置输出表（"Set Output Table"，本模块未实现，见文档）
  数据区：FF 09 <len16> <mode:1B> <count:1B> <条目…>
    mode=0  强制（每条目 10B 地址 + 值字节）
    mode=1  解除所列条目（每条目 10B 地址，无值）
    mode=2  解除全部（无条目；count 字段保持 0）
  条目（10B，FUN_10018f80 序列化）：
    [0]=0x10 语法标识
    [1]=类型 1=位 2=字节 4=字 6=双字（S7ANY 传输尺寸）
    [2:4]=BE16 长度/元素数（单点=1；该字段语义未在线验证）
    [4:6]=BE16 DB 号（V 区=1，其余=0）
    [6]=区码 0x81=I 0x82=Q 0x83=M 0x84=V(DB1)
    [7]=0
    [8:10]=BE16(字节地址<<3 | 位号)；非位 = BE16(字节地址<<3)
  值序列化（FUN_1000fd50）：位/字节=原样 1B；字=BE16；双字=BE32。
  反编译校验（FUN_100037a0/10019060）：位强制只允许 I/Q；M/V 区不允许位；
    模拟量/定时器/计数器区（3,4,5,6,7,0x1e,0x1f,0x20）不可强制。
  应答 payload = 每条目 1B 结果：0xFF=成功，其余=错误（FUN_10019120：
    1/3/5/6/7/10 → 地址非法/不可强制等）。

CLI（均需 --yes 显式确认）：
  python plc_force.py 192.168.1.10 force q0.0 1 --yes
  python plc_force.py 192.168.1.10 force vw100 4660 --yes
  python plc_force.py 192.168.1.10 unforce q0.0 --yes
  python plc_force.py 192.168.1.10 unforce-all --yes
  python plc_force.py --selftest
"""
import argparse
import re
import struct

from download import DownloadError, _err
from plc_auth import _userdata_err

UD_PARAM_EXT = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x48])
UD_SUB_FORCE = 0x0B

MODE_FORCE = 0x00        # 强制（含值）
MODE_UNFORCE = 0x01      # 解除所列
MODE_UNFORCE_ALL = 0x02  # 解除全部

AREAS = {"i": 0x81, "q": 0x82, "m": 0x83, "v": 0x84}
TYPE_BIT, TYPE_BYTE, TYPE_WORD, TYPE_DWORD = 1, 2, 4, 6

# FUN_10019120：条目级结果码 → 含义（HRESULT 映射反推，未在线验证）
ITEM_RESULT = {
    0xFF: "成功",
    1: "非法/不可强制（0xa018001e）",
    3: "条目无效（0xa0180019）",
    5: "区不可强制（0xa018001a）",
    6: "类型不支持（0xa018001b）",
    7: "超出数量上限（0xa018001d）",
    10: "越界/重叠（0xa018001c）",
}


class ForceError(DownloadError):
    """强制操作失败"""


def parse_force_addr(addr):
    """'i0.0'/'q1.5'/'mb3'/'vw100'/'vd200' → (area, byte, bit|None, type)"""
    a = addr.strip().lower()
    m = re.fullmatch(r"([iqmv])(\d+)\.(\d+)", a)
    if m:
        area = AREAS[m.group(1)]
        byte, bit = int(m.group(2)), int(m.group(3))
        if not 0 <= bit <= 7:
            raise ValueError(f"位号越界: {addr}")
        if area in (0x83, 0x84):
            raise ValueError(f"位强制只允许 I/Q 区（反编译校验 FUN_100037a0）: {addr}")
        return area, byte, bit, TYPE_BIT
    m = re.fullmatch(r"([iqmv])([bwd])(\d+)", a)
    if m:
        area = AREAS[m.group(1)]
        t = {"b": TYPE_BYTE, "w": TYPE_WORD, "d": TYPE_DWORD}[m.group(2)]
        return area, int(m.group(3)), None, t
    m = re.fullmatch(r"v([bwd])(\d+)", a)
    if m:
        t = {"b": TYPE_BYTE, "w": TYPE_WORD, "d": TYPE_DWORD}[m.group(1)]
        return 0x84, int(m.group(2)), None, t
    raise ValueError(f"无法解析地址: {addr!r}（支持 i0.0/q1.5/mb3/vb10/vw100/vd200）")


def build_item(area, byte_addr, bit, vtype, length=1):
    """10 字节强制条目（按 FUN_10018f80 逐字节还原）"""
    db_num = 1 if area == 0x84 else 0
    addr_field = (byte_addr << 3) | (bit if bit is not None else 0)
    return bytes([
        0x10, vtype,
        (length >> 8) & 0xFF, length & 0xFF,
        (db_num >> 8) & 0xFF, db_num & 0xFF,
        area, 0x00,
        (addr_field >> 8) & 0xFF, addr_field & 0xFF,
    ])


def serialize_value(vtype, value):
    """值字节序列化（按 FUN_1000fd50：字/双字转大端）"""
    if vtype == TYPE_BIT:
        return bytes([1 if value else 0])
    if vtype == TYPE_BYTE:
        return bytes([int(value) & 0xFF])
    if vtype == TYPE_WORD:
        return struct.pack(">H", int(value) & 0xFFFF)
    if vtype == TYPE_DWORD:
        return struct.pack(">I", int(value) & 0xFFFFFFFF)
    raise ValueError(f"不支持类型 {vtype}")


class SmartForce:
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
            raise ForceError(stage, ec, ecode)
        return resp or {}

    def _check_items(self, resp, n_sent, stage):
        """逐条检查应答 payload 中的条目结果字节（0xFF=成功）"""
        rd = resp.get("raw_data", b"") or b""
        if len(rd) >= 4 and rd[0] == 0xFF and rd[1] == 0x09:
            dlen = struct.unpack(">H", rd[2:4])[0]
            status = rd[4:4 + dlen]
        else:
            status = rd
        failures = [(i, b) for i, b in enumerate(status[:n_sent]) if b != 0xFF]
        if len(status) < n_sent:
            raise ForceError(stage, 0, 0,
                             f"应答条目结果不足（{len(status)} < {n_sent}）")
        if failures:
            desc = ", ".join(f"#{i}:{ITEM_RESULT.get(b, hex(b))}" for i, b in failures)
            raise ForceError(stage, 0, 0, f"条目失败: {desc}")
        return True

    # ---------- 协议步骤 ----------
    def force(self, items):
        """强制。items = [(addr, value), ...]，如 [("q0.0",1),("vw100",4660)]"""
        body = bytearray([MODE_FORCE, len(items)])
        for addr, value in items:
            area, byte, bit, vtype = parse_force_addr(addr)
            body += build_item(area, byte, bit, vtype)
            body += serialize_value(vtype, value)
        param = UD_PARAM_EXT + bytes([UD_SUB_FORCE]) + bytes(5)
        assert len(param) == 12
        data = b"\xff\x09" + struct.pack(">H", len(body)) + bytes(body)
        resp = self._xfer(param, data, stage="强制")
        return self._check_items(resp, len(items), "强制")

    def unforce(self, addrs):
        """解除所列地址的强制"""
        body = bytearray([MODE_UNFORCE, len(addrs)])
        for addr in addrs:
            area, byte, bit, vtype = parse_force_addr(addr)
            body += build_item(area, byte, bit, vtype)
        param = UD_PARAM_EXT + bytes([UD_SUB_FORCE]) + bytes(5)
        data = b"\xff\x09" + struct.pack(">H", len(body)) + bytes(body)
        resp = self._xfer(param, data, stage="解除强制")
        return self._check_items(resp, len(addrs), "解除强制")

    def unforce_all(self):
        """解除全部强制（mode=2，无条目）"""
        body = bytes([MODE_UNFORCE_ALL, 0x00])
        param = UD_PARAM_EXT + bytes([UD_SUB_FORCE]) + bytes(5)
        data = b"\xff\x09" + struct.pack(">H", len(body)) + body
        resp = self._xfer(param, data, stage="解除全部强制")
        rd = resp.get("raw_data", b"") or b""
        if len(rd) >= 4 and rd[0] == 0xFF and rd[1] == 0x09:
            dlen = struct.unpack(">H", rd[2:4])[0]
            status = rd[4:4 + dlen]
            bad = [b for b in status if b != 0xFF]
            if bad:
                raise ForceError("解除全部强制", 0, 0,
                                 f"存在失败条目: {[hex(b) for b in bad]}")
        return True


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


def _ack(sub, status_bytes=b"", eclass=0, ecode=0):
    rp = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x48, sub, 0, 0, 0, eclass, ecode])
    rd = (b"\xff\x09" + struct.pack(">H", len(status_bytes)) + status_bytes
          if status_bytes else b"")
    return {"raw_parameters": rp, "raw_data": rd, "error_code": 0, "sequence": 1}


def _selftest():
    # --- 1. 地址/条目构造 ---
    assert build_item(0x82, 0, 0, TYPE_BIT).hex() == "10010001000082000000"
    assert build_item(0x81, 1, 2, TYPE_BIT).hex() == "1001000100008100000a"
    assert build_item(0x84, 100, None, TYPE_WORD).hex() == "10040001000184000320"
    print("[自测] 条目构造 OK: q0.0 / i1.2 / vw100")

    # --- 2. 强制组包（位+字两条目） ---
    seen = []

    def responder(pdu):
        seen.append(pdu)
        return _ack(0x0B, b"\xff\xff")

    sf = SmartForce(_FakeSmart(responder))
    assert sf.force([("q0.0", 1), ("vw100", 4660)]) is True
    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert pdu[1] == 0x07 and plen == 12
    assert pdu[10:22] == bytes.fromhex("0001120812480b0000000000"[:24]), pdu[10:22].hex()
    body = (b"\xff\x09" + struct.pack(">H", 2 + 10 + 1 + 10 + 2)
            + bytes([0x00, 0x02])                      # mode=0 count=2
            + bytes.fromhex("10010001000082000000")    # q0.0 bit
            + bytes([0x01])                            # 值 1
            + bytes.fromhex("10040001000184000320")    # vw100 word
            + struct.pack(">H", 4660))                 # 值 0x1234
    assert pdu[22:] == body, f"{pdu[22:].hex()} != {body.hex()}"
    assert dlen == len(body)
    print("[自测] 强制组包 OK:", pdu.hex())

    # --- 3. 解除（仅地址，无值） ---
    seen.clear()
    sf2 = SmartForce(_FakeSmart(responder))
    assert sf2.unforce(["q0.0"]) is True
    pdu = seen[-1]
    body = (b"\xff\x09" + struct.pack(">H", 2 + 10)
            + bytes([0x01, 0x01]) + bytes.fromhex("10010001000082000000"))
    assert pdu[22:] == body
    print("[自测] 解除强制组包 OK:", pdu.hex())

    # --- 4. 解除全部 ---
    seen.clear()

    def responder_all(pdu):
        seen.append(pdu)
        return _ack(0x0B, b"")
    sf3 = SmartForce(_FakeSmart(responder_all))
    assert sf3.unforce_all() is True
    pdu = seen[-1]
    assert pdu[22:] == bytes.fromhex("ff090002") + bytes([0x02, 0x00])
    print("[自测] 解除全部组包 OK:", pdu.hex())

    # --- 5. 条目级失败判读 ---
    def resp_fail(pdu):
        return _ack(0x0B, b"\xff\x05")    # 第二条区不可强制
    try:
        SmartForce(_FakeSmart(resp_fail)).force([("q0.0", 1), ("mb3", 7)])
        raise SystemExit("应抛 ForceError")
    except ForceError as e:
        assert "#1" in str(e)
        print("[自测] 条目失败判读 OK:", e)

    # --- 6. 校验拒绝：M 区位强制 ---
    try:
        parse_force_addr("m1.0")
        raise SystemExit("应拒绝 M 区位强制")
    except ValueError as e:
        print("[自测] M 区位强制拒绝 OK:", e)

    print("plc_force 自测全部通过 ✓")
    return True


def main():
    ap = argparse.ArgumentParser(
        description="S7-200 SMART 强制 I/Q/M/V（⚠ 安全敏感，需 --yes 确认）")
    ap.add_argument("ip", nargs="?", help="PLC IP 地址，如 192.168.1.10")
    sub = ap.add_subparsers(dest="cmd")
    p_f = sub.add_parser("force", help="强制地址为给定值")
    p_f.add_argument("addr", help="如 q0.0 / vw100")
    p_f.add_argument("value", help="十进制或 0x 十六进制")
    p_u = sub.add_parser("unforce", help="解除单个地址强制")
    p_u.add_argument("addr")
    sub.add_parser("unforce-all", help="解除全部强制")
    ap.add_argument("--yes", action="store_true",
                    help="确认知晓强制风险（不指定则拒绝执行）")
    ap.add_argument("--selftest", action="store_true", help="离线自测（不连 PLC）")
    args = ap.parse_args()

    if args.selftest:
        _selftest()
        return
    if not args.ip or not args.cmd:
        ap.error("需要 ip 与子命令（force/unforce/unforce-all），或用 --selftest")
    if not args.yes:
        ap.error("强制是高危操作：请加 --yes 确认你了解现场风险")

    from s7conn import Smart200
    with Smart200(args.ip) as plc:
        sf = SmartForce(plc)
        if args.cmd == "force":
            value = int(args.value, 0)
            print(f"⚠ 强制 {args.addr} = {value}")
            sf.force([(args.addr, value)])
            print("✓ 强制成功")
        elif args.cmd == "unforce":
            sf.unforce([args.addr])
            print(f"✓ 已解除 {args.addr}")
        elif args.cmd == "unforce-all":
            print("⚠ 解除全部强制点")
            sf.unforce_all()
            print("✓ 已全部解除")


if __name__ == "__main__":
    main()
