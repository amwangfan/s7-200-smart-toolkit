# -*- coding: utf-8 -*-
"""
s7conn.py — S7-200 SMART 以太网连接与数据区读写（S7 协议，TCP 102）

实测特性（详见 docs/protocol-map.md）：
  - 读：I / Q / M / V 全区可读（V 区对应 DB1）
  - 写：M / V 可写；Q 区通信写入被固件禁止（物理输出只由程序驱动）
  - TSAP：本机 0x0100 / 对端 0x0300（SMART 常见组合，连接时自动尝试多组）

依赖：python-snap7 >= 3.8（纯 Python 模式，无需原生 libsnap7）
"""
import re

import snap7
from snap7 import Area
from snap7.util import get_bool, set_bool

# (local_tsap, connection_type, rack, slot) — remote_tsap = (ctype<<8)|(rack<<5)|slot
TSAP_CANDIDATES = [
    (0x0100, 3, 0, 0),   # remote 0x0300（S7-200/SMART 实测可用）
    (0x0100, 1, 0, 1),   # remote 0x0101
    (0x0100, 1, 0, 0),   # remote 0x0100
    (0x0100, 2, 0, 0),   # remote 0x0200
    (0x0100, 3, 0, 1),   # remote 0x0301
]

AREA_MAP = {
    "i": (Area.PE, 0),
    "q": (Area.PA, 0),
    "m": (Area.MK, 0),
    "v": (Area.DB, 1),   # V 区 = DB1
}


def parse_addr(addr):
    """'i1.0'/'q0.5'/'m1.5'/'v101.2'/'vb10'/'vw13'/'vd25' → (area, db, byte, bit, size)"""
    a = addr.strip().lower()
    m = re.fullmatch(r"([iqm])(\d+)\.(\d+)", a)
    if m:
        area, db = AREA_MAP[m.group(1)]
        return area, db, int(m.group(2)), int(m.group(3)), 1
    m = re.fullmatch(r"v(\d+)\.(\d+)", a)
    if m:
        return Area.DB, 1, int(m.group(1)), int(m.group(2)), 1
    m = re.fullmatch(r"v([bwd])(\d+)", a)
    if m:
        size = {"b": 1, "w": 2, "d": 4}[m.group(1)]
        return Area.DB, 1, int(m.group(2)), None, size
    m = re.fullmatch(r"([iqm])([bwd])(\d+)", a)
    if m:
        area, db = AREA_MAP[m.group(1)]
        size = {"b": 1, "w": 2, "d": 4}[m.group(2)]
        return area, db, int(m.group(3)), None, size
    raise ValueError(f"无法解析地址: {addr!r}（支持 i1.0 / q0.5 / m1.5 / v101.2 / vb10 / vw13 / vd25）")


class Smart200:
    """S7-200 SMART 连接。用法：with Smart200(ip) as plc: ..."""

    def __init__(self, ip, port=102):
        self.ip, self.port = ip, port
        self.client = snap7.client.Client()
        self.tsap = None

    def connect(self):
        for local, ctype, rack, slot in TSAP_CANDIDATES:
            try:
                c = snap7.client.Client()
                c.local_tsap = local
                c.connection_type = ctype
                c.connect(self.ip, rack, slot, self.port)
                self.client = c
                self.tsap = (local, (ctype << 8) | (rack << 5) | slot)
                return self
            except Exception:
                continue
        raise ConnectionError(f"无法连接 {self.ip}:{self.port}（已尝试全部 TSAP 组合）")

    def close(self):
        try:
            self.client.disconnect()
        except Exception:
            pass

    def __enter__(self):
        return self.connect()

    def __exit__(self, *_):
        self.close()

    # ---------- 位读写 ----------
    def read_bit(self, addr):
        area, db, byte, bit, _ = parse_addr(addr)
        if bit is None:
            raise ValueError(f"{addr} 不是位地址")
        data = self.client.read_area(area, db, byte, 1)
        return get_bool(data, 0, bit)

    def write_bit(self, addr, value):
        """写位。注意：Q 区写入会被 SMART 固件静默丢弃（详见文档）"""
        area, db, byte, bit, _ = parse_addr(addr)
        if bit is None:
            raise ValueError(f"{addr} 不是位地址")
        data = bytearray(self.client.read_area(area, db, byte, 1))
        set_bool(data, 0, bit, bool(value))
        self.client.write_area(area, db, byte, bytes(data))

    # ---------- 字/双字读写 ----------
    def read_int(self, addr):
        area, db, byte, bit, size = parse_addr(addr)
        if bit is not None:
            raise ValueError(f"{addr} 是位地址，请用 read_bit")
        data = self.client.read_area(area, db, byte, size)
        return int.from_bytes(data, "big", signed=True)

    def write_int(self, addr, value):
        area, db, byte, bit, size = parse_addr(addr)
        if bit is not None:
            raise ValueError(f"{addr} 是位地址，请用 write_bit")
        self.client.write_area(area, db, byte,
                               int(value).to_bytes(size, "big", signed=True))

    def read_real(self, addr):
        area, db, byte, bit, size = parse_addr(addr)
        if size != 4:
            raise ValueError("浮点请使用 vd 地址")
        data = self.client.read_area(area, db, byte, 4)
        return struct.unpack(">f", bytes(data))[0]

    def write_real(self, addr, value):
        area, db, byte, bit, size = parse_addr(addr)
        if size != 4:
            raise ValueError("浮点请使用 vd 地址")
        self.client.write_area(area, db, byte, struct.pack(">f", float(value)))

    def read_bytes(self, area_name, byte_start, count):
        area, db = AREA_MAP[area_name.lower()]
        return self.client.read_area(area, db, byte_start, count)

    # ---------- RUN / STOP ----------
    def stop(self):
        return self.client.plc_stop()

    def run(self):
        return self.client.plc_hot_start()


import struct  # noqa: E402  (read_real/write_real 用)
