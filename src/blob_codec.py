#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
blob_codec.py — S7-200 SMART 程序块 "fe 1e 44" 记录载荷的加/解扰 codec
=============================================================================

逆向结论（2026-12-12, 依据 blockbuilder.dll 2019-02 版反编译 + 全部样本验证）:

所谓"自定义压缩 blob" **不是压缩**，而是一种轻量 XOR 加扰（obfuscation）：

- 压缩方向（下载组块）: blockbuilder.dll `FUN_10028002`
      c[i] = ~( p[i] ^ k[i] )          k[i] = (k0 + 0x29*i) & 0xff
- 解析方向（上传解块）: blockbuilder.dll `FUN_10027fac`
      p[i] = ~( c[i] ) ^ k[i]          k[i] = (k0 + 0x29*i) & 0xff
  二者互为逆运算。

- 种子 k0 = CRC16(poly=0x8408 反射, init=0xFFFF) 对 **36 字节块头** 的
  高字节 ^ 低字节（`FUN_1001e8dd` 算 CRC 并字节交换；交换对 XOR 无影响）；
  若该值为 0x00 或 0xFF 则改用 0x69。
  —— 所以同一份程序下载到不同 PLC（块头时间戳不同）后 blob 字节完全不同，
     这也是"wbits 穷举失败"的原因：根本没有 deflate。

记录帧格式（代码段尾部，每个 POU 一条，解析见 FUN_1002358f）:

      fe 1e 44 <len:u16BE> 00 00 00 01 <payload[len] 已加扰>

  解析侧：RemoveAt 掉 9 字节头 → 对随后 len 字节原地 FUN_10027fac。

块总体布局（已修正 block-format.md 的字段互换错误）:

      [0:36)   块头
      [36:36+N2)          代码段   N2 = header[32:36] u32BE
      [36+N2 : 36+N2+N1)  元数据段 N1 = header[28:32] u32BE
                           OB1: <tag:2B> <declen:u32LE> <zlib 流>（恰好填满）

本模块用法:

      from blob_codec import decode, encode, seed_from_header, iter_records
      plain = decode(blob_bytes, seed_from_header(block[:36]))

CLI:  python3 blob_codec.py [blocks目录]   # 对全部样本做解码体检
"""

from __future__ import annotations
import struct
import zlib


# ---------------------------------------------------------------- CRC / 种子

def crc16_8408(data: bytes, init: int = 0xFFFF) -> int:
    """blockbuilder FUN_1001e8dd：反射 CRC-16，多项式 0x8408（=0x1021 反射），
    init=0xFFFF，无输出异或。函数末尾的字节交换对种子推导无影响。"""
    crc = init
    for b in data:
        for _ in range(8):
            mix = (crc ^ b) & 1
            crc >>= 1
            b >>= 1
            if mix:
                crc ^= 0x8408
    return crc & 0xFFFF


def seed_from_crc(crc: int) -> int:
    """FUN_10027fac/FUN_10028002 的种子修正：hi^lo，0x00/0xFF → 0x69。"""
    s = ((crc >> 8) ^ crc) & 0xFF
    return 0x69 if s in (0x00, 0xFF) else s


def seed_from_header(header36: bytes) -> int:
    """块头 36 字节 → 加扰种子字节。"""
    assert len(header36) == 36, "块头必须恰好 36 字节"
    return seed_from_crc(crc16_8408(header36))


# ------------------------------------------------------------------ 加/解扰

def decode(cipher: bytes, k0: int) -> bytes:
    """FUN_10027fac：p[i] = ~c[i] ^ k[i], k[i]=(k0+0x29*i)&0xff"""
    out = bytearray(len(cipher))
    k = k0 & 0xFF
    for i, c in enumerate(cipher):
        out[i] = (~c & 0xFF) ^ k
        k = (k + 0x29) & 0xFF
    return bytes(out)


def encode(plain: bytes, k0: int) -> bytes:
    """FUN_10028002：c[i] = ~(p[i] ^ k[i]), k[i]=(k0+0x29*i)&0xff"""
    out = bytearray(len(plain))
    k = k0 & 0xFF
    for i, p in enumerate(plain):
        out[i] = ~(p ^ k) & 0xFF
        k = (k + 0x29) & 0xFF
    return bytes(out)


# ------------------------------------------------------------------ 记录帧

RECORD_MAGIC = b"\xfe\x1e\x44"
RECORD_TRAILER = b"\x00\x00\x00\x01"


def make_record(plain: bytes, k0: int) -> bytes:
    """构造一条完整 fe 1e 44 记录（含 9 字节头）。"""
    if len(plain) > 0xFFFF:
        raise ValueError("payload 超长（u16 长度域）")
    return (RECORD_MAGIC + struct.pack(">H", len(plain)) + RECORD_TRAILER
            + encode(plain, k0))


def iter_records(buf: bytes, start: int = 0, end: int | None = None):
    """扫描 buf 中的 fe 1e 44 记录，yield (offset, length, payload_bytes)。
    长度域自洽校验：记录必须落在 [start,end) 内。"""
    end = len(buf) if end is None else end
    pos = start
    while True:
        i = buf.find(RECORD_MAGIC, pos, end)
        if i < 0 or i + 9 > end:
            return
        ln = struct.unpack(">H", buf[i + 3:i + 5])[0]
        if i + 9 + ln > end:
            pos = i + 1   # 可能是载荷内的误匹配，滑窗继续
            continue
        yield i, ln, buf[i + 9:i + 9 + ln]
        pos = i + 9 + ln


# ------------------------------------------------------------------ 块拆装

def split_block(block: bytes):
    """返回 (header36, code, sec2)。注意：header[32:36]=代码段长，
    header[28:32]=元数据段长（修正 block-format.md 的互换错误）。"""
    if len(block) < 36 or block[:2] != b"pp":
        raise ValueError("不是 pp 块")
    n1 = struct.unpack(">I", block[28:32])[0]   # sec2 长度
    n2 = struct.unpack(">I", block[32:36])[0]   # code 长度
    code = block[36:36 + n2]
    sec2 = block[36 + n2:36 + n2 + n1]
    return block[:36], code, sec2


def decode_block_blobs(block: bytes):
    """解出块内全部 fe 1e 44 记录 → list of dict(offset, length, plain)。"""
    header, code, sec2 = split_block(block)
    k0 = seed_from_header(header)
    out = []
    for off, ln, payload in iter_records(block, 36, len(block)):
        out.append({
            "offset": off,
            "section": "code" if off < 36 + len(code) else "sec2",
            "length": ln,
            "plain": decode(payload, k0),
        })
    return k0, out


def sec2_unpack(sec2: bytes):
    """拆分 OB1 元数据段: <tag:2B> <declen:u32LE> <zlib>。"""
    tag = sec2[:2]
    declen = struct.unpack("<I", sec2[2:6])[0]
    d = zlib.decompressobj()
    plain = d.decompress(sec2[6:])
    used = len(sec2[6:]) - len(d.unused_data)
    assert len(plain) == declen, f"declen 不符: {len(plain)} != {declen}"
    return tag, plain, sec2[6 + used:]


def sec2_pack(plain: bytes, tag: bytes = b"\x06\x00", level: int = 9) -> bytes:
    """构造 OB1 元数据段。tag 实测值: 13_OB1(空)=06 00, 11/212=92 00/93 00，
    语义未完全定性（疑似随内容变化的计数/标志），PLC 均接受。"""
    c = zlib.compressobj(level)
    body = c.compress(plain) + c.flush()
    return tag + struct.pack("<I", len(plain)) + body


# ------------------------------------------------------- 最小空块（尽力交付）

def make_empty_block(empty_pou_dir: bytes | None = None,
                     timestamps: bytes | None = None) -> bytes:
    """构造 13_OB1 风格的最小空 OB1 块（无 fe 1e 44 记录，无需加扰）。

    empty_pou_dir: 空工程的 POU 目录明文（1713B，见 docs/decompressed/13_OB1_full.bin）。
                   缺省抛异常——该模板需从真实空工程提取，不宜瞎编。
    timestamps:    12 字节 [16:28]（修改+创建时间戳，格式见 checksum-analysis.md）；
                   缺省全 0（PLC 不做内容校验）。
    """
    if empty_pou_dir is None:
        raise ValueError("需要空工程 POU 目录模板（如 13_OB1_full.bin）")
    code = (b"\xfe\x9c\x01\x4a\x82\x94\x07"   # 代码段头（版本9, 标志0x407）
            b"\xed"                           # MEND   (MAIN 空)
            b"\xd6\x00\x00\xe9"               # SBR 0 + RET
            b"\xcd\x00\x00\xe5")              # INT 0 + RETI
    sec2 = sec2_pack(empty_pou_dir, b"\x06\x00")
    total = 36 + len(code) + len(sec2)
    hdr = bytearray(36)
    hdr[0:2] = b"pp"
    hdr[4] = 0x13                              # 版本
    hdr[5] = 0x08                              # 块类型 OB
    hdr[6:8] = struct.pack(">H", 1)            # 块号 OB1
    hdr[8:12] = struct.pack(">I", total)
    if timestamps:
        hdr[16:28] = timestamps
    hdr[28:32] = struct.pack(">I", len(sec2))  # [28:32] = sec2 长度
    hdr[32:36] = struct.pack(">I", len(code))  # [32:36] = code 长度
    return bytes(hdr) + code + sec2


# ------------------------------------------------------------------ CLI 体检

def _summarize(plain: bytes) -> str:
    import re
    ascii_runs = re.findall(rb"[\x20-\x7e]{4,}", plain)
    zeros = plain.count(0)
    return (f"zeros={zeros}/{len(plain)} "
            f"head={plain[:24].hex()} ascii={[a.decode() for a in ascii_runs[:4]]}")


def main(argv):
    import glob
    import os
    root = argv[1] if len(argv) > 1 else os.path.join(os.path.dirname(__file__), "..", "blocks")
    for path in sorted(glob.glob(os.path.join(root, "*.bin"))):
        block = open(path, "rb").read()
        name = os.path.basename(path)
        try:
            k0, recs = decode_block_blobs(block)
        except Exception as e:
            print(f"{name}: split fail: {e}")
            continue
        print(f"{name}: seed=0x{k0:02x} records={len(recs)}")
        ok = True
        for r in recs:
            # encode 往返必须逐字节一致
            rt = encode(r["plain"], k0)
            raw = block[r["offset"] + 9: r["offset"] + 9 + r["length"]]
            mark = "OK" if rt == raw else "ROUNDTRIP-FAIL"
            ok &= rt == raw
            print(f"  @{r['offset']:#06x} [{r['section']}] len={r['length']:4d} "
                  f"rt={mark} {_summarize(r['plain'])}")
        try:
            _, sec2 = split_block(block)[1:]
            tag, plain, tail = sec2_unpack(sec2)
            print(f"  sec2: tag={tag.hex()} zlib→{len(plain)}B tail={len(tail)}B")
        except Exception as e:
            print(f"  sec2: ({e})")
        print(f"  => {'PASS' if ok else 'FAIL'}")


if __name__ == "__main__":
    import sys
    main(sys.argv)
