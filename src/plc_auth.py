# -*- coding: utf-8 -*-
"""
opensmart/plc_auth.py — S7-200 SMART CPU 密码鉴权（逆向成果实现）

协议依据：docs/auth.md（commL7.dll 反编译）
  鉴权走 USERDATA（rosctrl=0x07）安全组：param = 00 01 12 04 11 45 <sub> 00
    sub=3  请求质询：PLC 返回 2 字节会话字 + 20 字节随机质询
    sub=4  发送应答：20 字节 HMAC-SHA1 摘要
    sub=2  释放鉴权（logout）
  应答算法（FUN_10011130，证据见 docs/auth.md）：
    digest = HMAC_SHA1(key=HMAC_KEY44,
                       msg=SHA1(password || session2B) || challenge20B)
  错误码（commL7.dll FUN_1001a8b0 错误表）：
    D0/A1 需要密码  D6/01 口令语法错  D6/02 口令错误
    D6/03 已建立    D6/04 已释放      D6/05 CPU 中无密码

判成功唯一标准同 download.py：S7 头 error_class/error_code，
以及 USERDATA 应答 param[10]/param[11]（皆为 0 为成功）。

CLI：
  python plc_auth.py 192.168.1.10 login --password 12345678
  python plc_auth.py 192.168.1.10 logout
  python plc_auth.py --selftest
"""
import argparse
import hashlib
import hmac as hmac_mod
import struct

from download import DownloadError, _err

# commL7.dll DAT_10030338：HMAC-SHA1 固定 44 字节密钥（反编译提取，见 docs/auth.md）
HMAC_KEY44 = bytes.fromhex(
    "0009db09000714550006fe3b0002c26d"
    "000407b7000133000002fa010004dc9f"
    "00049ef70003b4220006a1df"
)

# USERDATA 参数模板（FUN_100136e0 @ commL7.dll:100136e0）
#   head 00 01 12 | 0x04 | 0x11 | 组号(0x45=安全/0x47=时钟) | 子功能 | 序号
UD_PARAM_SEC = bytes([0x00, 0x01, 0x12, 0x04, 0x11, 0x45])
UD_SUB_GET_CHALLENGE = 0x03     # param[6]=3：取质询
UD_SUB_SEND_RESPONSE = 0x04     # param[6]=4：送应答
UD_SUB_RELEASE = 0x02           # param[6]=2：释放鉴权

_AUTH_ERR_TEXT = {              # FUN_1001a8b0 @ 1001a8b0 错误表（鉴权相关部分）
    (0xD0, 0xA1): "需要密码（Password required）",
    (0xD2, 0x41): "当前保护级别不允许（Protection error）",
    (0xD6, 0x01): "口令语法错误（Password syntax error）",
    (0xD6, 0x02): "口令错误（Password incorrect）",
    (0xD6, 0x03): "密码已建立（Password already established）",
    (0xD6, 0x04): "密码已释放（Password already released）",
    (0xD6, 0x05): "CPU 中无密码（No password in CPU）",
}


class AuthError(DownloadError):
    """鉴权失败；eclass/ecode 同 S7 错误码"""


def _userdata_err(resp):
    """USERDATA 应答的错误字在 param[10]/[11]（反编译偏移 resp+0x14/+0x15）"""
    rp = resp.get("raw_parameters", b"") or b""
    if len(rp) >= 12:
        return rp[10], rp[11]
    return 0, 0


def _userdata_payload(resp):
    """USERDATA 应答数据区：FF 09 <len16BE> <payload>；失败返回 None"""
    rd = resp.get("raw_data", b"") or b""
    if len(rd) >= 4 and rd[0] == 0xFF and rd[1] == 0x09:
        dlen = struct.unpack(">H", rd[2:4])[0]
        return bytes(rd[4:4 + dlen])
    return None


def compute_response(password, session, challenge):
    """纯函数：按逆向算法计算 20 字节应答摘要（便于离线自测）

    password: 原始口令 bytes（Micro/WIN SMART 直接送 ASCII 字节，未做大小写/填充处理）
    session:  质询应答 payload[0:2] 的 2 字节会话字（原样参与 SHA1）
    challenge: 质询应答 payload[2:22] 的 20 字节随机数
    """
    inner = hashlib.sha1(bytes(password) + bytes(session)).digest()
    return hmac_mod.new(HMAC_KEY44, inner + bytes(challenge), hashlib.sha1).digest()


class SmartAuth:
    """挂在已有 Smart200 连接上使用（与 SmartDownloader 同款）"""

    def __init__(self, smart):
        self.s7 = smart
        self.c = smart.client
        self.authorized = False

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
            detail = _AUTH_ERR_TEXT.get((ec, ecode), "")
            raise AuthError(stage, ec, ecode, detail)
        return resp or {}

    @staticmethod
    def _ud_param(sub):
        """安全组 USERDATA 参数（8 字节）：00 01 12 04 11 45 <sub> 00"""
        return UD_PARAM_SEC + bytes([sub, 0x00])

    # ---------- 协议步骤 ----------
    def get_challenge(self):
        """sub=3 请求质询 → (session: 2B, challenge: 20B)

        请求数据区 4 字节 = 0a 00 00 00（FUN_100136e0 非数据形态）。
        应答 payload 布局：payload[0:2]=会话字, payload[2:22]=20B 质询。
        """
        resp = self._xfer(self._ud_param(UD_SUB_GET_CHALLENGE),
                          bytes([0x0A, 0, 0, 0]), stage="取质询")
        payload = _userdata_payload(resp)
        if payload is None or len(payload) < 22:
            raise AuthError("取质询", 0, 0,
                            f"应答数据区格式不符（payload={payload!r}）")
        return bytes(payload[0:2]), bytes(payload[2:22])

    def send_response(self, digest20):
        """sub=4 发送 20 字节应答摘要"""
        if len(digest20) != 20:
            raise ValueError("应答摘要必须为 20 字节")
        data = b"\xff\x09" + struct.pack(">H", 20) + bytes(digest20)
        self._xfer(self._ud_param(UD_SUB_SEND_RESPONSE), data, stage="送应答")

    def release(self):
        """sub=2 释放鉴权（logout）"""
        self._xfer(self._ud_param(UD_SUB_RELEASE),
                   bytes([0x0A, 0, 0, 0]), stage="释放鉴权")

    # ---------- 完整流程 ----------
    def login(self, password):
        """密码鉴权（质询-应答）。成功返回 True。

        无密码保护时 PLC 回 D6/05「CPU 中无密码」——视为成功（无需鉴权）。
        口令错误 D6/02、语法错 D6/01 等按 AuthError 抛出。
        """
        pw = password.encode("ascii") if isinstance(password, str) else bytes(password)
        try:
            session, challenge = self.get_challenge()
        except AuthError as e:
            if (e.eclass, e.ecode) == (0xD6, 0x05):   # No password in CPU
                self.authorized = True
                return True
            raise
        digest = compute_response(pw, session, challenge)
        self.send_response(digest)
        self.authorized = True
        return True

    def logout(self):
        """释放鉴权。D6/04「已释放」/ D6/05「无密码」/ D2/41「无保护级别」容忍（幂等）。"""
        try:
            self.release()
        except AuthError as e:
            if (e.eclass, e.ecode) in ((0xD6, 0x04), (0xD6, 0x05), (0xD2, 0x41)):
                self.authorized = False
                return True
            raise
        self.authorized = False
        return True


# ================= 离线自测（FakeClient，无需真实 PLC） =================

def _fake_userdata_ack(sub, payload=b"", eclass=0, ecode=0, seq_echo=True):
    """构造 USERDATA 应答 dict（模拟 snap7 parse_response 的输出形态）"""
    rp = bytes([0x00, 0x01, 0x12, 0x08, 0x12, 0x45, sub, 0x00, 0, 0, eclass, ecode])
    rd = b"\xff\x09" + struct.pack(">H", len(payload)) + payload if payload else b""
    return {"raw_parameters": rp, "raw_data": rd, "error_code": 0, "sequence": 1}


class _FakeProto:
    def __init__(self):
        self._seq = 0

    def _next_sequence(self):
        self._seq = (self._seq + 1) & 0xFFFF
        return self._seq


class FakeClient:
    """记录发出的 PDU，并按脚本回包"""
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


def _selftest():
    """离线自测：断言组包字节级正确 + 应答解析正确"""
    # --- 1. 取质询请求组包 ---
    session = bytes([0xAB, 0xCD])
    challenge = bytes(range(0x30, 0x30 + 20))
    seen = []

    def responder(pdu):
        seen.append(pdu)
        # 头: 32 07 0000 seq plen dlen
        assert pdu[0] == 0x32 and pdu[1] == 0x07, "rosctrl 必须为 0x07(USERDATA)"
        plen = struct.unpack(">H", pdu[6:8])[0]
        param = pdu[10:10 + plen]
        sub = param[6]
        if sub == 3:
            return _fake_userdata_ack(3, session + challenge)
        if sub == 4:
            return _fake_userdata_ack(4)
        if sub == 2:
            return _fake_userdata_ack(2)
        raise AssertionError(f"未知子功能 {sub}")

    auth = SmartAuth(_FakeSmart(responder))
    sess, chal = auth.get_challenge()
    assert sess == session and chal == challenge, "质询解析错误"

    pdu = seen[-1]
    plen, dlen = struct.unpack(">HH", pdu[6:10])
    assert plen == 8 and dlen == 4, f"取质询 plen/dlen 应为 8/4，实际 {plen}/{dlen}"
    assert pdu[10:18] == bytes.fromhex("0001120411450300"), \
        f"取质询 param 错误: {pdu[10:18].hex()}"
    assert pdu[18:22] == bytes([0x0A, 0, 0, 0]), "取质询数据区应为 0a 00 00 00"
    print("[自测] 取质询组包 OK:", pdu.hex())

    # --- 2. 应答摘要算法（与 hashlib/hmac 参考实现一致性 + 已知向量） ---
    digest = compute_response(b"12345678", session, challenge)
    ref = hmac_mod.new(HMAC_KEY44,
                       hashlib.sha1(b"12345678" + session).digest() + challenge,
                       hashlib.sha1).digest()
    assert digest == ref and len(digest) == 20
    # 已知答案向量（冻结回归）
    assert compute_response(b"12345678", bytes(2), bytes(20)).hex() == \
        "f4c744d668327a63cca3107ea97cf690c152eac5", "HMAC 密钥/算法回归失败"
    print("[自测] 应答算法 OK (HMAC-SHA1, 已知向量通过):", digest.hex())

    # --- 3. 送应答组包 + login 全流程 ---
    seen.clear()
    ok = auth.login("12345678")
    assert ok and auth.authorized
    assert len(seen) == 2, "login 应发 2 帧（取质询+送应答）"
    pdu2 = seen[1]
    plen, dlen = struct.unpack(">HH", pdu2[6:10])
    assert plen == 8 and dlen == 0x18, f"送应答 plen/dlen 应为 8/24，实际 {plen}/{dlen}"
    assert pdu2[10:18] == bytes.fromhex("0001120411450400")
    assert pdu2[18:22] == bytes.fromhex("ff090014"), "送应答数据头应为 ff 09 00 14"
    expect = compute_response(b"12345678", session, challenge)
    assert pdu2[22:42] == expect, "送应答摘要与算法输出不一致"
    print("[自测] login 全流程 OK，送应答组包:", pdu2.hex())

    # --- 4. logout 组包 ---
    seen.clear()
    auth.logout()
    pdu3 = seen[0]
    assert pdu3[10:18] == bytes.fromhex("0001120411450200")
    assert pdu3[18:22] == bytes([0x0A, 0, 0, 0])
    assert not auth.authorized
    print("[自测] logout 组包 OK:", pdu3.hex())

    # --- 5. 错误路径：口令错误 D6/02、无密码 D6/05 ---
    def bad_responder(pdu):
        return _fake_userdata_ack(3, eclass=0xD6, ecode=0x02)
    try:
        SmartAuth(_FakeSmart(bad_responder)).get_challenge()
        raise SystemExit("D6/02 应抛 AuthError")
    except AuthError as e:
        assert (e.eclass, e.ecode) == (0xD6, 0x02) and "口令错误" in str(e)
        print("[自测] 错误判读 OK:", e)

    def nopw_responder(pdu):
        return _fake_userdata_ack(3, eclass=0xD6, ecode=0x05)
    a2 = SmartAuth(_FakeSmart(nopw_responder))
    assert a2.login("whatever") is True and a2.authorized, "D6/05 应视为无需鉴权"
    print("[自测] 无密码 CPU (D6/05) 幂等通过 OK")

    print("plc_auth 自测全部通过 ✓")
    return True


def main():
    ap = argparse.ArgumentParser(
        description="S7-200 SMART CPU 密码鉴权（USERDATA 安全组，质询-应答）")
    ap.add_argument("ip", nargs="?", help="PLC IP 地址，如 192.168.1.10")
    sub = ap.add_subparsers(dest="cmd")
    p_login = sub.add_parser("login", help="密码鉴权（登录）")
    p_login.add_argument("--password", required=True, help="CPU 密码（ASCII）")
    sub.add_parser("logout", help="释放鉴权")
    ap.add_argument("--selftest", action="store_true", help="离线自测（不连 PLC）")
    args = ap.parse_args()

    if args.selftest:
        _selftest()
        return
    if not args.ip or not args.cmd:
        ap.error("需要 ip 与子命令（login/logout），或用 --selftest")

    from s7conn import Smart200
    with Smart200(args.ip) as plc:
        auth = SmartAuth(plc)
        if args.cmd == "login":
            auth.login(args.password)
            print("✓ 鉴权成功（或 CPU 无密码保护）")
        elif args.cmd == "logout":
            auth.logout()
            print("✓ 鉴权已释放")


if __name__ == "__main__":
    main()
