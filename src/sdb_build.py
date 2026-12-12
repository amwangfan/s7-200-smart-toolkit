#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""sdb_build.py — S7-200 SMART SDB0（系统块）解析器 + 编译器

逆向结论（证据见 docs/sdb-format.md；样本=三台真实 PLC 的 SDB0 备份）：

  * SDB0 块 = 36B 标准块头（类型 0x0b、块号 0）+ 代码段（即系统块配置原文，
    不加扰、不压缩）+ 空元数据段（头 [28:32]=0）。代码段 = 记录序列：
        记录 = [总长度 u8][参数 ID u8][标志字节 b2][标志字节 b3][数据 …]
        总长度含自身 2B 头；b2/b3 语义随参数而定；首字节 0xff 为扩展长度形式
        （[ff][id][u16BE len][b2][b3][…]，len 不含 2B 扩展头）。
  * 参数 ID（反编译实证，blockbuilder.dll FUN_10025de2 + compilers.dll
    SDB*::GetParamId + Interface Classes.dll SDBData::SetBlockData 分派）：
        0x02 通信后台时间   0x03 通信口0      0x80 通信口1
        0x06 断电保持范围   0x83 以太网       0x90 启动模式
        0x91 密码/权限      0x92 数据写入限制 0xa0 CPU（IO 配置）
        0xa2 信号板         0xa3..0xa8 信号模块 0..5
        0xc0..0xc2 运动控制轴 0..2          0xb0..0xb3 含义未确认
  * 记录排列顺序（样本 + Interface Classes SDBCommon::GetBlockData 一致）：
        03 → 06×6 → 02 → 90 → 83 → 91 → 92 → a0 → a2..a8 → c0..c2 → b0..b3

用法：
  python3 sdb_build.py parse <sdb0.bin>            # 解析为 JSON
  python3 sdb_build.py build <spec.json> [-o out]  # 由规格生成块镜像
  python3 sdb_build.py roundtrip <sdb0.bin>        # 解析→重建→比对（忽略时间戳）

规格 JSON 示例（缺省项取样本默认值）：
  {"port0": {"station": 2, "baud": 9600},
   "startup": {"mode": "STOP", "allow_missing_hardware": true,
               "allow_config_errors": true},
   "retentive": [{"area": "V", "width": "BYTE", "offset": 0, "count": 0}, ...],
   "background_time": 10, "security": {"level": 1},
   "ethernet": {"ip": "192.168.2.1", "mask": "255.255.255.0",
                "gateway": "0.0.0.0", "fixed_ip": false}}
"""
from __future__ import annotations

import argparse
import json
import struct
import sys

from block import s7_timestamps  # noqa: E402

# ----------------------------------------------------------------- 常量

# 参数 ID → 名称（反编译实证）
PARAM_NAMES = {
    0x02: "COM_BACKGROUND(通信后台时间)",
    0x03: "COMMPORT0(通信口0)",
    0x80: "COMMPORT1(通信口1)",
    0x06: "RETENTIVERANGE(断电保持范围)",
    0x83: "ETHERNET(以太网)",
    0x90: "STARTUP(启动模式)",
    0x91: "SECURITY(密码/权限)",
    0x92: "DATAWRITE(数据写入限制)",
    0xa0: "CPU(IO配置)",
    0xa2: "SIGNALBOARD(信号板)",
}
for _i in range(6):
    PARAM_NAMES[0xa3 + _i] = f"SIGNALMODULE{_i}(信号模块{_i})"
for _i in range(3):
    PARAM_NAMES[0xc0 + _i] = f"MOTIONAXIS{_i}(运动控制轴{_i})"
# 0xb0..0xb3 含义未确认（样本中为空记录；SetBlockData 分派器无对应 case）

# 通信口波特率枚举（值→块内代码；证据：wpyoga 社区文档 + 样本默认 1=9600，
# 其余代码未在样本中实证）
BAUD_TO_CODE = {9600: 1, 19200: 2, 187500: 4}
CODE_TO_BAUD = {v: k for k, v in BAUD_TO_CODE.items()}

# 启动模式枚举（证据：wpyoga 社区文档对工程文件格式的记载；
# 块内枚举未直接实证，三台样本均为 0）
STARTUP_TO_CODE = {"STOP": 0, "RUN": 1, "LAST": 2}
CODE_TO_STARTUP = {v: k for k, v in STARTUP_TO_CODE.items()}

# 断电保持范围：存储区/宽度编码（证据：wpyoga 社区文档工程文件格式 +
# Interface Classes SDBMotionControl::SetBlockData 中 ADDRESS_STRUCT{0,2,0x10,…} 旁证）
AREA_TO_CODE = {"V": 0x10, "M": 0x20, "T": 0x40, "C": 0x80}
CODE_TO_AREA = {v: k for k, v in AREA_TO_CODE.items()}
WIDTH_TO_CODE = {"BYTE": 2, "WORD": 4, "DWORD": 8}
CODE_TO_WIDTH = {v: k for k, v in WIDTH_TO_CODE.items()}
# 断电保持记录第 7 字节疑似 S7 协议区域码：V=0x84 有样本实证；
# M/T/C 按 S7 协议公开区域码推定（未在样本中实证）
AREA_TO_S7CODE = {"V": 0x84, "M": 0x83, "T": 0x1D, "C": 0x1C}
S7CODE_TO_AREA = {v: k for k, v in AREA_TO_S7CODE.items()}

DEFAULT_ETHERNET = {
    "ip": "192.168.2.1", "mask": "255.255.255.0",
    "gateway": "0.0.0.0", "fixed_ip": False,
}


# ----------------------------------------------------------------- 记录读写

def _read_records(payload: bytes):
    """切分 SDB 代码段为记录列表 [(off, id, b2, b3, data)]。

    普通形式：[len u8][id][b2][b3][data[len-4]]，len 含 2B 头；
    扩展形式：len 字节为 0xff 时 [ff][id][len u16BE][b2][b3][data[len-4]]，
    总长 = len + 2（证据：Interface Classes SDBData::SetBlockData 0x10003fe4）。
    """
    recs = []
    pos = 0
    n = len(payload)
    while pos < n:
        ln = payload[pos]
        if pos + 2 > n:
            raise ValueError(f"记录头越界 @{pos:#x}")
        rid = payload[pos + 1]
        if ln == 0xFF:
            if pos + 6 > n:
                raise ValueError(f"扩展记录头越界 @{pos:#x}")
            ln = struct.unpack(">H", payload[pos + 2:pos + 4])[0]
            b2, b3 = payload[pos + 4], payload[pos + 5]
            data = payload[pos + 6:pos + 2 + ln]
            total = ln + 2
        else:
            if ln < 2 or pos + ln > n:
                raise ValueError(f"记录长度非法 @{pos:#x} len={ln}")
            b2, b3 = payload[pos + 2], payload[pos + 3]
            data = payload[pos + 4:pos + ln]
            total = ln
        recs.append((pos, rid, b2, b3, data))
        pos += total
    if pos != n:
        raise ValueError("记录序列未恰好铺满代码段")
    return recs


def _pack_record(rid: int, b2: int, b3: int, data: bytes) -> bytes:
    """组一条记录（只用普通形式；数据长度需 ≤ 251）。"""
    total = 4 + len(data)
    if total > 0xFF:
        # 扩展形式（本工具生成的记录都不会触发；保留实现备查）：
        # 存 u16BE = 4 + 数据长，解析侧步长 = 该值 + 2（SDBData::SetBlockData）
        return (b"\xff" + bytes([rid]) + struct.pack(">H", total)
                + bytes([b2, b3]) + data)
    return bytes([total, rid, b2, b3]) + data


# ----------------------------------------------------------------- 字段级编解码

def _ip_to_bytes(ip: str) -> bytes:
    parts = ip.split(".")
    if len(parts) != 4 or any(not p.isdigit() or not 0 <= int(p) <= 255 for p in parts):
        raise ValueError(f"非法 IPv4 地址: {ip!r}")
    return bytes(int(p) for p in parts)


def _pack_commport0(station: int, baud_code: int) -> bytes:
    """通信口 0 记录（28B）。布局实证：Interface Classes
    SDBCommunicationPorts::GetBlockData 0x1000b956 / SetBlockData 0x100024fa。
    字节 9 = 站地址；字节 11 = 波特率代码。"""
    rec = bytearray(28)
    rec[0] = 0x1C
    rec[1] = 0x03
    rec[2:6] = b"\x20\x00\x01\x01"   # 0x1010020 LE，常量
    rec[6:8] = b"\x01\x00"           # 常量
    rec[8] = 0x1F                    # 常量（允许的主站地址上限?）
    rec[9] = station & 0xFF          # 站地址
    rec[10] = 0x03                   # 常量
    rec[11] = baud_code & 0xFF       # 波特率代码
    rec[12] = 0x00                   # 口0 固定 0（口1 此处为另一字段）
    rec[13:17] = b"\x00\x00\x0a\x00"  # 0xa0000 LE，常量
    rec[17] = 0x0B                   # 常量
    rec[18:22] = b"\x00\x00\x00\x64"  # 0x64000000 LE，常量
    rec[22:26] = b"\x00\x27\x00\x27"  # 0x27002700 LE，常量
    rec[26:28] = b"\x00\x01"         # 0x100 LE，常量
    return bytes(rec)


def _pack_retentive(index: int, area: str, width: str, offset: int,
                    count: int) -> bytes:
    """断电保持范围记录（14B）。payload 10B：
    [0]=存储区 [1]=宽度 [2:4]=元素数 u16BE（实证） [4:6]=0001（样本常量，未确认）
    [6]=S7 区域码（V=0x84 实证，余推定） [7:10]=偏移 u24BE（未实证，样本=0）。
    """
    payload = bytes([
        AREA_TO_CODE[area], WIDTH_TO_CODE[width],
        (count >> 8) & 0xFF, count & 0xFF,
        0x00, 0x01,
        AREA_TO_S7CODE[area],
        (offset >> 16) & 0xFF, (offset >> 8) & 0xFF, offset & 0xFF,
    ])
    return _pack_record(0x06, index, 0x00, payload)


def _parse_retentive(b2: int, data: bytes) -> dict:
    return {
            "index": b2,
            "area": CODE_TO_AREA.get(data[0], f"0x{data[0]:02x}"),
            "width": CODE_TO_WIDTH.get(data[1], f"0x{data[1]:02x}"),
            "count": struct.unpack(">H", data[2:4])[0],
            "field4_5": data[4:6].hex(),      # 含义未确认（样本=0001）
            "s7_area_code": data[6],          # 疑似 S7 区域码
            "offset": int.from_bytes(data[7:10], "big"),  # 疑似偏移（未实证）
        }


def _pack_startup(mode_code: int, allow_missing: bool, allow_cfg_err: bool) -> bytes:
    """启动模式记录（6B）：b2=CPU 模式，b3=硬件允许标志打包
    （EncodeHardware 0x1000b70d：缺硬件允许 bit0、配置错误允许 bit1）。"""
    hw = (1 if allow_missing else 0) | (2 if allow_cfg_err else 0)
    return _pack_record(0x90, mode_code, hw, b"\x00\x00")


def _pack_ethernet(spec: dict) -> bytes:
    """以太网记录（96B）：b2=0，b3=固定 IP 标志，随后 4B IP / 4B 掩码 /
    4B 网关（网络字节序）+ 80B 站名（样本为 0）。
    实证：Interface Classes SDBEthernet::GetBlockData 0x1000bccb。"""
    data = (_ip_to_bytes(spec["ip"]) + _ip_to_bytes(spec["mask"])
            + _ip_to_bytes(spec["gateway"]) + bytes(80))
    return _pack_record(0x83, 0x00, 1 if spec.get("fixed_ip") else 0, data)


def _pack_security(level: int) -> bytes:
    """密码/权限记录（26B）：b2=标志(样本0，未确认)，b3=权限等级
    （1=完全/2=读取/3=最低/4=禁止上载，默认 1——SDBSecurity::Empty 实证），
    随后 22B 密码散列区（无密码全 0）。"""
    return _pack_record(0x91, 0x00, level & 0xFF, bytes(22))


# 样本默认记录（SR30 实机 SDB0；含义未逐字段确认的按原样常量保留）
# a0 CPU 记录：b2=00 b3=01 + 114B IO 配置（IOMapping/ExpectedConfig/
#   输出表/参数段=输入滤波 18×"00 07" + 输出参数 12×"00 30"，SR30）
_DEFAULT_CPU_B2 = 0x00
_DEFAULT_CPU_B3 = 0x01
_DEFAULT_CPU_DATA = bytes.fromhex(
    "0008010000" "00"                                  # 占位（不用；见下）
    )


def _default_cpu_data() -> bytes:
    """样本 SR30 的 CPU 记录数据段（114B），逐字节来自真实备份。"""
    return bytes.fromhex(
        "0008010000000000"              # IO 映射子记录（8B）：I/Q 基址均 0
        "001e0100" "0001" "00000000"    # 期望配置子记录（30B，续）
        "80000300" "00000001" "00010000"
        "007e0013" "00030002"           # DI 数据 3B / DO 数据 2B（SR30=18DI/12DO）
        "0008010000000000"              # 输出表子记录（8B）：STOP 不保持
        "00440100"                      # 参数段子记录头（68B，续）
        "0002" + "0007" * 18            # 数字量输入参数：18 点，滤波码 0x07（6.4ms）
        + "0002" + "0030" * 12          # 数字量输出参数：12 点
    )


def _default_tail_records() -> bytes:
    """a2..a8 / c0..c2 / b0..b3 共 14 条空记录（样本原样，顺序实证）。"""
    out = bytearray()
    for rid in (0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8,
                0xC0, 0xC1, 0xC2, 0xB0, 0xB1, 0xB2, 0xB3):
        out += _pack_record(rid, 0x00, 0x00, b"")
    return bytes(out)


# ----------------------------------------------------------------- 解析 / 构建

def parse_sdb0(block: bytes) -> dict:
    """解析 SDB0 块镜像 → 结构化 dict。"""
    if len(block) < 36 or block[:2] != b"pp":
        raise ValueError("不是 pp 块")
    if block[5] != 0x0B:
        raise ValueError(f"块类型 {block[5]:#x} != 0x0b（非 SDB）")
    num = struct.unpack(">H", block[6:8])[0]
    total = struct.unpack(">I", block[8:12])[0]
    n1 = struct.unpack(">I", block[28:32])[0]
    n2 = struct.unpack(">I", block[32:36])[0]
    if total != len(block) or 36 + n1 + n2 != len(block):
        raise ValueError("块长度字段与文件大小不符")
    payload = block[36:36 + n2]
    recs = _read_records(payload)

    out = {"block_num": num, "records": []}
    for off, rid, b2, b3, data in recs:
        r = {"offset": off, "id": rid, "b2": b2, "b3": b3,
             "name": PARAM_NAMES.get(rid, "含义未确认"),
             "data_hex": data.hex()}
        if rid == 0x03 and len(data) >= 24:   # 通信口0
            # 站地址/波特率在记录绝对偏移 9/11（含 4B 头）→ data 相对偏移 5/7
            r["port0"] = {"station": data[5],
                          "baud_code": data[7],
                          "baud": CODE_TO_BAUD.get(data[7])}
        elif rid == 0x06:
            r["retentive"] = _parse_retentive(b2, data)
        elif rid == 0x02:
            r["background_time"] = b2
        elif rid == 0x90:
            r["startup"] = {
                "mode_code": b2,
                "mode": CODE_TO_STARTUP.get(b2, f"0x{b2:02x}"),
                "allow_missing_hardware": bool(b3 & 1),
                "allow_config_errors": bool(b3 & 2),
            }
        elif rid == 0x83 and len(data) >= 92:
            r["ethernet"] = {
                "fixed_ip": bool(b3),
                "ip": ".".join(str(x) for x in data[0:4]),
                "mask": ".".join(str(x) for x in data[4:8]),
                "gateway": ".".join(str(x) for x in data[8:12]),
            }
        elif rid == 0x91:
            r["security"] = {"level": b3, "b2": b2}
        out["records"].append(r)
    return out


def build_sdb0(spec: dict) -> bytes:
    """由规格 dict 生成 SDB0 块镜像。缺省字段 = 样本默认值。"""
    port0 = spec.get("port0", {})
    station = int(port0.get("station", 2))
    baud = port0.get("baud", 9600)
    baud_code = BAUD_TO_CODE.get(int(baud))
    if baud_code is None:
        raise ValueError(f"不支持的波特率 {baud}（已知 9600/19200/187500）")
    if not 0 <= station <= 126:
        raise ValueError("站地址超出 PPI 范围 0..126")

    startup = spec.get("startup", {})
    mode = startup.get("mode", "STOP")
    if isinstance(mode, str):
        mode_code = STARTUP_TO_CODE[mode.upper()]
    else:
        mode_code = int(mode)

    # 断电保持范围：6 条；缺省 = 样本默认（V/BYTE/偏移0/元素数0）
    ret = spec.get("retentive")
    if ret is None:
        ret = [{"area": "V", "width": "BYTE", "offset": 0, "count": 0}] * 6
    if len(ret) != 6:
        raise ValueError("断电保持范围必须恰好 6 条")
    for e in ret:
        if "raw" in e:      # 允许直接给 10B 原始 payload（十六进制）
            bytes.fromhex(e["raw"])
        else:
            AREA_TO_CODE[e["area"].upper()]
            WIDTH_TO_CODE[e["width"].upper()]

    body = bytearray()
    body += _pack_commport0(station, baud_code)
    for i, e in enumerate(ret):
        if "raw" in e:
            raw = bytes.fromhex(e["raw"])
            if len(raw) != 10:
                raise ValueError("retentive raw 必须 10 字节")
            body += _pack_record(0x06, i, 0x00, raw)
        else:
            body += _pack_retentive(i, e["area"].upper(), e["width"].upper(),
                                    int(e.get("offset", 0)), int(e.get("count", 0)))
    body += _pack_record(0x02, int(spec.get("background_time", 10)) & 0xFF, 0x00, b"")
    body += _pack_startup(mode_code,
                          bool(startup.get("allow_missing_hardware", True)),
                          bool(startup.get("allow_config_errors", True)))
    body += _pack_ethernet(spec.get("ethernet", DEFAULT_ETHERNET))
    body += _pack_security(int(spec.get("security", {}).get("level", 1)))
    body += _pack_record(0x92, 0x00, 0x00,
                         bytes.fromhex("1002" "0000" "0001" "84" "000000"))
    body += _pack_record(0xA0, _DEFAULT_CPU_B2, _DEFAULT_CPU_B3,
                         _default_cpu_data())
    body += _default_tail_records()

    hdr = bytearray(36)
    hdr[0:2] = b"pp"
    hdr[4] = 0x13                      # 版本
    hdr[5] = 0x0B                      # 类型 SDB
    hdr[6:8] = struct.pack(">H", 0)    # 块号 SDB0
    hdr[8:12] = struct.pack(">I", 36 + len(body))
    hdr[16:28] = s7_timestamps()
    hdr[28:32] = struct.pack(">I", 0)           # 元数据段长度 = 0
    hdr[32:36] = struct.pack(">I", len(body))   # 代码段 = 配置原文
    return bytes(hdr) + bytes(body)


def spec_from_parsed(parsed: dict) -> dict:
    """parse_sdb0 结果 → build_sdb0 可用的规格（round-trip 用）。"""
    spec = {}
    ret = [None] * 6
    for r in parsed["records"]:
        if "port0" in r:
            spec["port0"] = {"station": r["port0"]["station"],
                             "baud": r["port0"]["baud"] or 9600}
        elif "retentive" in r:
            ret[r["retentive"]["index"]] = {"raw": r["data_hex"]}
        elif "background_time" in r:
            spec["background_time"] = r["background_time"]
        elif "startup" in r:
            spec["startup"] = {
                "mode": r["startup"]["mode_code"],
                "allow_missing_hardware": r["startup"]["allow_missing_hardware"],
                "allow_config_errors": r["startup"]["allow_config_errors"],
            }
        elif "ethernet" in r:
            spec["ethernet"] = r["ethernet"]
        elif "security" in r:
            spec["security"] = {"level": r["security"]["level"]}
    spec["retentive"] = [e or {"raw": "10020000000184000000"} for e in ret]
    return spec


# ----------------------------------------------------------------- CLI

def main():
    ap = argparse.ArgumentParser(description="S7-200 SMART SDB0 系统块解析/编译器")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("parse", help="解析 SDB0 块为 JSON")
    p.add_argument("block")
    b = sub.add_parser("build", help="由 JSON 规格生成 SDB0 块")
    b.add_argument("spec")
    b.add_argument("-o", "--out", default=None)
    r = sub.add_parser("roundtrip", help="解析→重建→比对（忽略时间戳）")
    r.add_argument("block")
    args = ap.parse_args()

    if args.cmd == "parse":
        parsed = parse_sdb0(open(args.block, "rb").read())
        print(json.dumps(parsed, ensure_ascii=False, indent=2))
    elif args.cmd == "build":
        spec = json.load(open(args.spec, encoding="utf-8"))
        block = build_sdb0(spec)
        if args.out:
            open(args.out, "wb").write(block)
            print(f"写出 {args.out}（{len(block)} 字节）")
        else:
            sys.stdout.buffer.write(block)
    elif args.cmd == "roundtrip":
        raw = open(args.block, "rb").read()
        spec = spec_from_parsed(parse_sdb0(raw))
        rebuilt = build_sdb0(spec)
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
