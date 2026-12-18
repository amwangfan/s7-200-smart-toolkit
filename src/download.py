# -*- coding: utf-8 -*-
"""
opensmart/download.py — S7-200 SMART 程序块下载器（逆向成果实现）

协议依据：docs/download-flow-detailed.md（commL7.dll 反编译 + 黑盒实测）
时序：0xFA 请求 → 0xFB 分片推送 → 0xFC 结束 → 0x28 "_INSE" 激活
判成功唯一标准：应答 S7 PDU 的 [10]=error_class、[11]=error_code 皆为 0

文件名规则： "_" + %02X类型 + %05d块号 + "P"   （OB=0x08 DB=0x0A SDB=0x0B）
_INSE/_DELE 参数里用 8 字符无下划线形式。
"""
import re
import struct

BLOCK_TYPE_CODES = {"OB": 0x08, "DB": 0x0A, "SDB": 0x0B}


class DownloadError(Exception):
    def __init__(self, stage, eclass, ecode, detail=""):
        self.stage, self.eclass, self.ecode = stage, eclass, ecode
        super().__init__(f"[{stage}] PLC 拒绝: class={eclass:#04x} code={ecode:#04x} {detail}")


def _filename(block_type, block_num):
    """'_0A00001P' 形式；_INSE/_DELE 用无下划线 8 字符"""
    tc = BLOCK_TYPE_CODES[block_type.upper()]
    return f"_{tc:02X}{block_num:05d}P", f"{tc:02X}{block_num:05d}P"


def _err(resp_or_exc):
    """从应答（原始 S7 PDU bytes / dict / 异常）提取 (error_class, error_code)"""
    if isinstance(resp_or_exc, (bytes, bytearray)):
        if len(resp_or_exc) >= 12 and resp_or_exc[0] == 0x32:
            return resp_or_exc[10], resp_or_exc[11]
        return (-1, -1)
    if isinstance(resp_or_exc, dict):
        return resp_or_exc.get("error_class") or 0, resp_or_exc.get("error_code") or 0
    s = str(resp_or_exc)
    m = re.search(r"class=0x([0-9a-fA-F]+), code=0x([0-9a-fA-F]+)", s)
    if m:
        return int(m.group(1), 16), int(m.group(2), 16)
    # python-snap7 USERDATA 报错格式："... (0xd605)" 或 "error 0x8001:"
    m2 = re.search(r"\(0x([0-9a-fA-F]{4})\)|error 0x([0-9a-fA-F]{4})", s)
    if m2:
        val = int(m2.group(1) or m2.group(2), 16)
        return (val >> 8) & 0xFF, val & 0xFF
    return (-1, -1)


class SmartDownloader:
    """挂在已有 Smart200 连接上使用"""

    def __init__(self, smart):
        self.s7 = smart            # plc.Smart200 实例（已连接）
        self.c = smart.client
        # 协商后的 PDU（snap7 连接时已 setup）；分片上限 = PDU - 0x20
        nego = getattr(self.c, "pdu_length", 240) or 240
        nego = max(0x70, min(nego, 0x3C0))
        self.chunk_max = nego - 0x20

    # ---------- 底层收发 ----------
    def _xfer(self, param, data=b"", stage="?"):
        proto = self.c.protocol
        header = struct.pack(">BBHHHH", 0x32, 0x01, 0, proto._next_sequence(),
                             len(param), len(data))
        try:
            resp = self.c._send_receive(header + param + data)
            ec, ecode = _err(resp)
        except Exception as e:
            ec, ecode = _err(e)
        if ec != 0 or ecode != 0:
            raise DownloadError(stage, ec, ecode)
        return True

    # ---------- 协议步骤 ----------
    def pi_service(self, name8, service):
        """0x28 PI 服务：_INSE / _DELE / _MODU …（36B Job, plen=26）"""
        param = bytes.fromhex("28 00 00 00 00 00 00 FD 00 0A 01 00".replace(" ", "")) \
            + name8.encode("ascii") + bytes([len(service)]) + service.encode("ascii")
        self._xfer(param, stage=service)

    def delete_block(self, block_type, block_num):
        """删除旧块；块不存在(80/01 或 d2/09)容忍"""
        _, name8 = _filename(block_type, block_num)
        try:
            self.pi_service(name8, "_DELE")
            return True
        except DownloadError as e:
            if (e.eclass, e.ecode) in ((0x80, 0x01), (0xD2, 0x09)):
                return False
            raise

    def request_download(self, block_type, block_num, block_bytes):
        """0xFA 请求下载"""
        fname, _ = _filename(block_type, block_num)
        total = len(block_bytes)
        mc7 = struct.unpack(">H", block_bytes[0x22:0x24])[0] if len(block_bytes) >= 0x24 else 0
        param = bytes([0xFA, 0x00, 0x01]) + bytes(5) \
            + bytes([len(fname)]) + fname.encode("ascii") \
            + bytes([0x0D, 0x01]) \
            + f"{total:06d}".encode("ascii") + f"{mc7:06d}".encode("ascii")
        assert len(param) == 32
        self._xfer(param, stage="0xFA请求下载")

    def push_data(self, block_type, block_num, block_bytes, on_progress=None):
        """0xFB 分片推送块镜像（含 36B pp 头，整包）"""
        fname, _ = _filename(block_type, block_num)
        offset = 0
        total = len(block_bytes)
        while True:
            remain = total - offset
            chunk_len = remain if remain <= self.chunk_max else self.chunk_max
            more = 1 if remain > self.chunk_max else 0
            chunk = block_bytes[offset:offset + chunk_len]
            param = bytes([0xFB, more, 0x01]) + bytes(5) \
                + bytes([len(fname)]) + fname.encode("ascii")
            data = struct.pack(">H", chunk_len) + b"\x00\xfb" + chunk
            self._xfer(param, data, stage="0xFB数据推送")
            offset += chunk_len
            if on_progress:
                on_progress(offset, total)
            if not more:
                break

    def download_ended(self, block_type, block_num):
        """0xFC 下载结束"""
        fname, _ = _filename(block_type, block_num)
        param = bytes([0xFC, 0x00, 0x01]) + bytes(5) \
            + bytes([len(fname)]) + fname.encode("ascii")
        self._xfer(param, stage="0xFC下载结束")

    def insert_block(self, block_type, block_num):
        """_INSE 激活（单块下载无子块表，用 _INSE）"""
        _, name8 = _filename(block_type, block_num)
        self.pi_service(name8, "_INSE")

    # ---------- 完整流程 ----------
    def download_block(self, block_type, block_num, block_bytes,
                       delete_first=True, on_progress=None):
        """完整下载一个块。delete_first：先幂等删除同名旧块"""
        if delete_first:
            deleted = self.delete_block(block_type, block_num)
            print(f"  [_DELE] {block_type}{block_num}: {'已删除旧块' if deleted else '无旧块(继续)'}")
        print(f"  [0xFA] 请求下载 {block_type}{block_num} ({len(block_bytes)}B)…")
        self.request_download(block_type, block_num, block_bytes)
        print(f"  [0xFB] 分片推送（每片≤{self.chunk_max}B）…")
        self.push_data(block_type, block_num, block_bytes, on_progress)
        print("  [0xFC] 下载结束…")
        self.download_ended(block_type, block_num)
        print("  [_INSE] 激活…")
        self.insert_block(block_type, block_num)
        print(f"  ✓ {block_type}{block_num} 下载完成")
        return True


def download_file(smart, path, block_type=None, block_num=None,
                  delete_first=True, on_progress=None):
    """从块镜像文件下载。类型/块号缺省时从块头自描述字节读取（块[5]=类型, 块[6:8]=块号BE）"""
    data = open(path, "rb").read()
    if data[:2] != b"pp":
        raise ValueError("不是块镜像（缺 pp 签名）")
    if block_type is None:
        tc = data[5]
        inv = {v: k for k, v in BLOCK_TYPE_CODES.items()}
        if tc not in inv:
            raise ValueError(f"未知块类型字节 {tc:#x}")
        block_type = inv[tc]
    if block_num is None:
        block_num = struct.unpack(">H", data[6:8])[0]
    dl = SmartDownloader(smart)
    return dl.download_block(block_type, block_num, data,
                             delete_first=delete_first, on_progress=on_progress)
