#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""db_build.py — S7-200 SMART DB1（数据块，V 区初始值页）解析器 + 编译器

逆向结论（证据见 docs/db-format.md；样本=三台真实 PLC 的 DB1 备份，
均为无初始值的空数据块，逐字节一致）：

  * DB1 块 = 36B 标准块头（类型 0x0a、块号 1）+ Area1（代码段，原始 V 区
    初始值镜像，本样本为空）+ Area3（元数据段，压缩的页面/标签信息）。
    头 [32:36]=Area1 长度，[28:32]=Area3 长度（blockbuilder FUN_1001da0f 实证）。
  * Area3 线格式：[tag u8 = 0x02][解压长度 u16LE][zlib 流（级别 6）]
    ——与 OB1 元数据段（tag 2B + declen u32LE）不同的变体，
    证据：blockbuilder FUN_10020b5f（读 u8）/ FUN_10020be6（读 u16LE）。
  * Area3 明文（564B，样本）：
        [0]    0x0f                版本/标记（blockbuilder FUN_10020094 按 0x0e/0x0f 分支）
        [1:5]  u32LE = 7 + 页数*542
        [5:7]  u16LE 页数（样本=1）
        [7:549]        每页 542B 页面记录（样本仅偏移 534 处 = 0x04，含义未确认）
        [549]  u8 标签页数（样本=1）
        每标签页：[u8 名长][名字 GBK][u16 00 00][u8 00]（样本="页面_1"）
        尾部：u32LE 数据条目数（样本=0）+ 每条目（地址间隙填 0 + 3~4B 类型记录，
              类型码含义未确认，故本工具生成时写 0 条）
    构建侧证据：blockbuilder FUN_1001f349。
  * Area1 = 从 VB0 起的值镜像，按最高占用地址截断；多字节数值**大端**存放，
    字符串写原始字符（证据：compilers.dll MW200DBCompiler::CompileDBTab
    0x10014bb0：case 8/4/2/1 依次右移 24/16/8/0 位写入；字符串逐字符写入）。

支持类型：BYTE / WORD / DWORD / INT / DINT / REAL / STRING。

用法：
  python3 db_build.py parse <db1.bin>            # 解析为 JSON
  python3 db_build.py build <spec.json> [-o out] # 由规格生成块镜像
  python3 db_build.py roundtrip <db1.bin>        # 解析→重建→比对（忽略时间戳）

规格 JSON 示例：
  {"page_name": "页面_1",
   "values": [{"addr": 0, "type": "BYTE", "value": 16#7F},
              {"addr": 2, "type": "REAL", "value": 3.25},
              {"addr": 8, "type": "STRING", "value": "abc"}]}
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import zlib

from block import s7_timestamps  # noqa: E402

# 样本单页（"页面_1"）的 542B 页面记录模板：仅偏移 534 处为 0x04（含义未确认），
# 其余全 0。来自真实空数据块备份，逐字节保留。
_PAGE_RECORD_542 = bytearray(542)
_PAGE_RECORD_542[534] = 0x04
PAGE_RECORD_TEMPLATE = bytes(_PAGE_RECORD_542)

AREA3_TAG = 0x02          # Area3 压缩包 tag 字节（样本实证）

# 类型 → (字节数, 有符号, 浮点)
_TYPES = {
    "BYTE": (1, False, False),
    "WORD": (2, False, False),
    "DWORD": (4, False, False),
    "INT": (2, True, False),
    "DINT": (4, True, False),
    "REAL": (4, False, True),
    "STRING": (None, False, False),
}


# ----------------------------------------------------------------- Area1/Area3

def area3_pack(plain: bytes) -> bytes:
    """Area3 明文 → 块内压缩包：[02][declen u16LE][zlib(level 6)]。"""
    if len(plain) > 0xFFFF:
        raise ValueError("Area3 明文超长（u16 长度域）")
    body = zlib.compress(plain, 6)      # 级别 6 与样本逐字节一致（实测）
    return bytes([AREA3_TAG]) + struct.pack("<H", len(plain)) + body


def area3_unpack(blob: bytes) -> bytes:
    """块内压缩包 → Area3 明文。"""
    if len(blob) < 3 or blob[0] != AREA3_TAG:
        raise ValueError("Area3 压缩包 tag 非法")
    declen = struct.unpack("<H", blob[1:3])[0]
    plain = zlib.decompress(blob[3:])
    if len(plain) != declen:
        raise ValueError(f"Area3 解压长度 {len(plain)} != 声明 {declen}")
    return plain


def build_area3_plain(page_name: str, page_record: bytes = PAGE_RECORD_TEMPLATE,
                      n_value_entries: int = 0) -> bytes:
    """组 Area3 明文（单页 + 单标签页 + 条目计数）。

    注：尾部"每条目类型记录"的含义未确认（样本为空），本工具写条目数 0。
    """
    if len(page_record) != 542:
        raise ValueError("页面记录必须 542 字节")
    name = page_name.encode("gbk", errors="replace")
    if len(name) > 255:
        raise ValueError("页面名过长")
    out = bytearray()
    out.append(0x0F)
    out += struct.pack("<I", 7 + 542)      # 头 + 页记录总长
    out += struct.pack("<H", 1)            # 页数 = 1
    out += page_record
    out.append(1)                          # 标签页数 = 1
    out.append(len(name))
    out += name
    out += b"\x00\x00\x00"                 # u16 + u8（样本为 0，含义未确认）
    out += struct.pack("<I", n_value_entries)
    return bytes(out)


def parse_area3_plain(plain: bytes) -> dict:
    """解析 Area3 明文（样本布局；未确认字段原样保留 hex）。"""
    if len(plain) < 7 or plain[0] != 0x0F:
        raise ValueError("Area3 明文标记非法")
    total, pages = struct.unpack("<I", plain[1:5])[0], struct.unpack("<H", plain[5:7])[0]
    pos = 7
    recs = []
    for _ in range(pages):
        recs.append(plain[pos:pos + 542].hex())
        pos += 542
    tabs = []
    if pos < len(plain):
        ntabs = plain[pos]
        pos += 1
        for _ in range(ntabs):
            nl = plain[pos]
            name = plain[pos + 1:pos + 1 + nl].decode("gbk", errors="replace")
            rest = plain[pos + 1 + nl:pos + 4 + nl]
            tabs.append({"name": name, "tail_hex": rest.hex()})
            pos += 4 + nl
    entries = struct.unpack("<I", plain[pos:pos + 4])[0] if pos + 4 <= len(plain) else None
    return {"total_len_field": total, "pages": pages, "page_records": recs,
            "tabs": tabs, "value_entries": entries, "tail_hex": plain[pos + 4:].hex()}


# ----------------------------------------------------------------- 值镜像

def build_area1(values: list) -> bytes:
    """值规格列表 → V 区初始值镜像（大端数值，字符串写原始字符 GBK）。

    每条：{"addr": <VB 偏移>, "type": "BYTE|WORD|DWORD|INT|DINT|REAL|STRING",
           "value": ...}
    """
    image = bytearray()
    for item in values:
        addr = int(item["addr"])
        if addr < 0:
            raise ValueError("addr 必须 ≥ 0")
        typ = item["type"].upper()
        if typ not in _TYPES:
            raise ValueError(f"不支持的类型 {typ}")
        size, signed, is_float = _TYPES[typ]
        v = item["value"]
        if typ == "STRING":
            data = str(v).encode("gbk", errors="replace")
        elif is_float:
            data = struct.pack(">f", float(v))
        else:
            if isinstance(v, str):          # 允许 "16#7F" / "2#1010" 写法
                v = _parse_int_literal(v)
            data = int(v).to_bytes(size, "big", signed=signed)
        end = addr + len(data)
        if end > len(image):
            image += bytes(end - len(image))
        image[addr:end] = data
    return bytes(image)


def _parse_int_literal(s: str) -> int:
    s = s.strip()
    if s.startswith("16#"):
        return int(s[3:], 16)
    if s.startswith("2#"):
        return int(s[2:], 2)
    if s.startswith("8#"):
        return int(s[2:], 8)
    return int(s, 0)


def parse_area1(image: bytes) -> list:
    """Area1 只能按字节原样呈现（类型信息在 Area3 条目里，样本为空）。"""
    return [{"addr": i, "value": b} for i, b in enumerate(image) if b] or []


# ----------------------------------------------------------------- 块拆装

def parse_db1(block: bytes) -> dict:
    """解析 DB1 块镜像 → 结构化 dict。"""
    if len(block) < 36 or block[:2] != b"pp":
        raise ValueError("不是 pp 块")
    if block[5] != 0x0A:
        raise ValueError(f"块类型 {block[5]:#x} != 0x0a（非 DB）")
    num = struct.unpack(">H", block[6:8])[0]
    total = struct.unpack(">I", block[8:12])[0]
    n1 = struct.unpack(">I", block[28:32])[0]   # Area3 长度
    n2 = struct.unpack(">I", block[32:36])[0]   # Area1 长度
    if total != len(block) or 36 + n1 + n2 != len(block):
        raise ValueError("块长度字段与文件大小不符")
    area1 = block[36:36 + n2]
    area3_blob = block[36 + n2:36 + n2 + n1]
    out = {"block_num": num, "area1_hex": area1.hex(), "area1_len": n2}
    if n1:
        plain = area3_unpack(area3_blob)
        out["area3"] = parse_area3_plain(plain)
    return out


def build_db1(spec: dict) -> bytes:
    """由规格 dict 生成 DB1 块镜像。"""
    page_name = spec.get("page_name", "页面_1")
    values = spec.get("values", [])
    area1 = build_area1(values)
    page_record = (bytes.fromhex(spec["page_record_hex"])
                   if "page_record_hex" in spec else PAGE_RECORD_TEMPLATE)
    plain = build_area3_plain(page_name, page_record,
                              n_value_entries=int(spec.get("value_entries", 0)))
    area3 = area3_pack(plain)

    hdr = bytearray(36)
    hdr[0:2] = b"pp"
    hdr[4] = 0x13                      # 版本
    hdr[5] = 0x0A                      # 类型 DB
    hdr[6:8] = struct.pack(">H", 1)    # 块号 DB1
    hdr[8:12] = struct.pack(">I", 36 + len(area1) + len(area3))
    hdr[16:28] = s7_timestamps()
    hdr[28:32] = struct.pack(">I", len(area3))   # Area3（元数据段）长度
    hdr[32:36] = struct.pack(">I", len(area1))   # Area1（代码段）长度
    return bytes(hdr) + area1 + area3


def spec_from_parsed(parsed: dict) -> dict:
    """parse_db1 结果 → build_db1 可用的规格（round-trip 用）。"""
    spec = {"values": [], "page_name": "页面_1",
            "value_entries": 0}
    a3 = parsed.get("area3")
    if a3 and a3["tabs"]:
        spec["page_name"] = a3["tabs"][0]["name"]
    if a3 and a3["page_records"]:
        spec["page_record_hex"] = a3["page_records"][0]
    if a3 and a3.get("value_entries"):
        spec["value_entries"] = a3["value_entries"]
    # Area1 原样回填（类型信息未确认，round-trip 用原始字节）
    if parsed.get("area1_hex"):
        spec["_area1_hex"] = parsed["area1_hex"]
    return spec


def _build_db1_roundtrip(spec: dict) -> bytes:
    """round-trip 专用：Area1 有原始字节时直接回填。"""
    if spec.pop("_area1_hex", None) is not None:
        area1_raw = bytes.fromhex(spec["_area1_hex"])
        page_name = spec.get("page_name", "页面_1")
        page_record = (bytes.fromhex(spec["page_record_hex"])
                       if "page_record_hex" in spec else PAGE_RECORD_TEMPLATE)
        plain = build_area3_plain(page_name, page_record,
                                  int(spec.get("value_entries", 0)))
        area3 = area3_pack(plain)
        hdr = bytearray(36)
        hdr[0:2] = b"pp"
        hdr[4] = 0x13
        hdr[5] = 0x0A
        hdr[6:8] = struct.pack(">H", 1)
        hdr[8:12] = struct.pack(">I", 36 + len(area1_raw) + len(area3))
        hdr[16:28] = s7_timestamps()
        hdr[28:32] = struct.pack(">I", len(area3))
        hdr[32:36] = struct.pack(">I", len(area1_raw))
        return bytes(hdr) + area1_raw + area3
    return build_db1(spec)


# ----------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(description="S7-200 SMART DB1 数据块解析/编译器")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse", help="解析 DB1 块为 JSON")
    p.add_argument("block")
    b = sub.add_parser("build", help="由 JSON 规格生成 DB1 块")
    b.add_argument("spec")
    b.add_argument("-o", "--out", default=None)
    r = sub.add_parser("roundtrip", help="解析→重建→比对（忽略时间戳）")
    r.add_argument("block")
    args = ap.parse_args()

    if args.cmd == "parse":
        parsed = parse_db1(open(args.block, "rb").read())
        print(json.dumps(parsed, ensure_ascii=False, indent=2))
    elif args.cmd == "build":
        spec = json.load(open(args.spec, encoding="utf-8"))
        block = build_db1(spec)
        if args.out:
            open(args.out, "wb").write(block)
            print(f"写出 {args.out}（{len(block)} 字节）")
        else:
            sys.stdout.buffer.write(block)
    elif args.cmd == "roundtrip":
        raw = open(args.block, "rb").read()
        spec = spec_from_parsed(parse_db1(raw))
        rebuilt = _build_db1_roundtrip(spec)
        a, b2 = bytearray(raw), bytearray(rebuilt)
        a[16:28] = b2[16:28] = bytes(12)     # 屏蔽时间戳
        if bytes(a) == bytes(b2):
            print(f"round-trip OK（{len(raw)} 字节，时间戳除外逐字节一致）")
        else:
            diffs = [i for i in range(min(len(a), len(b2))) if a[i] != b2[i]]
            print(f"round-trip FAIL：len {len(a)} vs {len(b2)}，"
                  f"前 10 处差异偏移: {[hex(i) for i in diffs[:10]]}")
            sys.exit(1)


if __name__ == "__main__":
    main()
