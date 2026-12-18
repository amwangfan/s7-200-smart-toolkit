# -*- coding: utf-8 -*-
"""
opensmart/upload.py — S7-200 SMART 程序块上传器（逆向成果实现）

协议依据：docs/download-flow-detailed.md §13.5 + docs/download-protocol.md §上传对照
  0x1D 开始上传（e930 模板 28B Job：func + 7×00 + 文件名长度9 + 9字符文件名）
  0x1E 续传取片（Job plen=8：`1E 00×6 <upload_id>`），应答数据标记 0x00FD（兼容经典 0x00FB）
  0x1F 结束上传（Job plen=8：`1F 00×6 <upload_id>`）
判错标准同下载：应答 S7 PDU 的 error_class/error_code 皆为 0（见 download._err）。

实测细节（upload_id 位置、块长 ASCII）以硬件回包为准，本实现做宽容解析：
  - upload_id 缺省 0x01；块长未给出时以 more 标志/空数据为结束条件。
"""
import re
import struct

from download import BLOCK_TYPE_CODES, DownloadError, _err

UPLOAD_DATA_MARKERS = (0x00FD, 0x00FB)     # SMART=0x00FD（真机实证）；0x00FB 兼容经典 S7


def _upload_filename(block_type, block_num, fs="A"):
    """上传文件名：'_0800001A' 形式（A=Active 工作存储区；下载用 P=Passive）"""
    tc = BLOCK_TYPE_CODES[block_type.upper()]
    return f"_{tc:02X}{block_num:05d}{fs}"


class SmartUploader:
    """挂在已有 Smart200 连接上使用（与 SmartDownloader 同款）"""

    def __init__(self, smart):
        self.s7 = smart                    # plc.Smart200 实例（已连接）
        self.c = smart.client
        nego = getattr(self.c, "pdu_length", 240) or 240
        nego = max(0x70, min(nego, 0x3C0))
        self.chunk_max = nego - 0x20
        self.last_upload_id = None

    # ---------- 底层收发（返回完整应答 dict，供数据提取）----------
    def _xfer(self, param, stage="?"):
        proto = self.c.protocol
        header = struct.pack(">BBHHHH", 0x32, 0x01, 0, proto._next_sequence(),
                             len(param), 0)
        resp = None
        try:
            resp = self.c._send_receive(header + param)
            ec, ecode = _err(resp)
        except Exception as e:
            ec, ecode = _err(e)
        if ec != 0 or ecode != 0:
            raise DownloadError(stage, ec, ecode)
        return resp or {}

    # ---------- 协议步骤 ----------
    def start_upload(self, block_type, block_num):
        """0x1D 开始上传 → (upload_id, block_length|None)"""
        fname = _upload_filename(block_type, block_num, fs="A")
        param = bytes([0x1D]) + bytes(7) + bytes([len(fname)]) + fname.encode("ascii")
        resp = self._xfer(param, stage="0x1D开始上传")
        rp = resp.get("raw_parameters", b"") or b""
        rd = resp.get("raw_data", b"") or b""
        upload_id = rp[7] if len(rp) >= 8 else 0x01
        block_len = None
        # 真机格式：rp[8]=ASCII长度(实测为7), rp[9:9+alen]="0005153"
        if len(rp) >= 10 and 1 <= rp[8] <= len(rp) - 9:
            s = rp[9:9 + rp[8]]
            if s.isdigit():
                block_len = int(s)
        if block_len is None:
            for blob in (rp, rd):
                m = re.search(rb"(\d{3,8})", blob)
                if m:
                    block_len = int(m.group(1))
                    break
        self.last_upload_id = upload_id
        return upload_id, block_len

    def upload_chunk(self, upload_id):
        """0x1E 取一片 → (payload: bytes, more: bool)"""
        param = bytes([0x1E]) + bytes(6) + bytes([upload_id & 0xFF])
        resp = self._xfer(param, stage="0x1E取片")
        rp = resp.get("raw_parameters", b"") or b""
        rd = resp.get("raw_data", b"") or b""
        payload = b""
        if len(rd) >= 4:
            dlen, marker = struct.unpack(">HH", rd[:4])
            if marker in UPLOAD_DATA_MARKERS and dlen <= len(rd) - 4:
                payload = rd[4:4 + dlen]
            else:
                payload = rd             # 宽容：无标准标记时整段当作负载
        elif rd:
            payload = rd
        more = bool(len(rp) >= 2 and rp[0] == 0x1E and rp[1] == 1)
        return payload, more

    def end_upload(self, upload_id):
        """0x1F 结束上传（尽力而为，不抛错）"""
        param = bytes([0x1F]) + bytes(6) + bytes([upload_id & 0xFF])
        try:
            self._xfer(param, stage="0x1F结束上传")
        except DownloadError:
            pass

    # ---------- 完整流程 ----------
    def upload_block(self, block_type="OB", block_num=1, max_bytes=1 << 20):
        """上传整个块镜像（含 36B pp 头），返回 bytes"""
        upload_id, block_len = self.start_upload(block_type, block_num)
        chunks = bytearray()
        try:
            while True:
                payload, more = self.upload_chunk(upload_id)
                chunks += payload
                if not more:
                    break
                if block_len is not None and len(chunks) >= block_len:
                    break
                if len(chunks) > max_bytes:
                    raise DownloadError("0x1E取片", 0, 0,
                                        f"超过最大块长 {max_bytes}B（协议异常保护）")
        finally:
            self.end_upload(upload_id)
        data = bytes(chunks)
        if block_len is not None:
            data = data[:block_len]
        return data
