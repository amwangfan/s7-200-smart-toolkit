# -*- coding: utf-8 -*-
"""
opensmart/block.py — 从字节码流构造完整可下载 OB1 块

块结构（实测+逆向双重验证）：
  [0:36)  头："pp" + 版本13 + 类型08 + 块号 + 总长 + 时间戳12B(任意) + sec2长 + code长
  [36:..) 元数据段 sec2：tag(2B) + declen(u32LE) + zlib(POU目录)
  [..:..) 代码段：fe 9c 01 4a 82 94 07 + MAIN指令流 + ed(MEND)
                + d6 00 00 e9(SBR_0 空+RET) + cd 00 00 e5(INT_0 空+RETI)

无内容校验和（块头[16:28]只是时间戳，checksum-hunter 实证）。
"""
import os
import struct
import sys
import time

from blob_codec import sec2_pack   # noqa: E402

CODE_PREFIX = b"\xfe\x9c\x01\x4a\x82\x94\x07"
EMPTY_SBR0 = b"\xd6\x00\x00\xe9"     # SBR_0 标记 + RET
EMPTY_INT0 = b"\xcd\x00\x00\xe5"     # INT_0 标记 + RETI
MEND = b"\xed"

_POU_TEMPLATE = None


def pou_dir_template():
    """13_OB1 空工程 POU 目录明文（1713B 模板）"""
    global _POU_TEMPLATE
    if _POU_TEMPLATE is None:
        _POU_TEMPLATE = open(
            os.path.join(os.path.dirname(os.path.abspath(__file__)), "pou_dir_empty.bin"),
            "rb").read()
    return _POU_TEMPLATE


def s7_timestamps(now=None):
    """生成块头 [16:28] 的 12 字节时间戳（修改+创建，同构各 6B）。
    编码（checksum-hunter 实证）：u32BE 当日毫秒 & 0x0FFFFFFF + u16BE 1984-01-01 起天数"""
    t = now or time.time()
    lt = time.localtime(t)
    ms = ((lt.tm_hour * 3600 + lt.tm_min * 60 + lt.tm_sec) * 1000) & 0x0FFFFFFF
    days = int(t // 86400) - 4018      # 1984-01-01 = epoch 日 4018
    one = struct.pack(">IH", ms, days)
    return one + one                   # 修改时间 + 创建时间


def build_ob1_block(main_stream: bytes, pou_dir: bytes = None,
                    sec2_tag: bytes = b"\x06\x00") -> bytes:
    """MAIN 指令流 → 完整 OB1 块镜像（旧接口：sec2 套空壳模板，词数组与代码段不一致，
    仅供对照；新代码请用 build_ob1_block_v2）"""
    code = CODE_PREFIX + main_stream + MEND + EMPTY_SBR0 + EMPTY_INT0
    sec2 = sec2_pack(pou_dir if pou_dir is not None else pou_dir_template(),
                     tag=sec2_tag)
    total = 36 + len(code) + len(sec2)
    hdr = bytearray(36)
    hdr[0:2] = b"pp"
    hdr[4] = 0x13                      # 版本
    hdr[5] = 0x08                      # 类型 OB
    hdr[6:8] = struct.pack(">H", 1)    # OB1
    hdr[8:12] = struct.pack(">I", total)
    hdr[16:28] = s7_timestamps()
    hdr[28:32] = struct.pack(">I", len(sec2))   # [28:32] = sec2 长度
    hdr[32:36] = struct.pack(">I", len(code))   # [32:36] = code 长度
    return bytes(hdr) + code + sec2             # 顺序：头 + 代码段 + 元数据段


# ---------------------------------------------------------------------------
# 自建块 v2：sec2 与代码段严格一致（词数组=逐块长度表，TLV=POU 目录）
# 规则证据：docs/ladder-format.md §2/§3（11/212/13 三个真实块逐字节核验）
# ---------------------------------------------------------------------------

def _cstr(name: str) -> bytes:
    b = name.encode('gb2312', errors='replace')
    return bytes([len(b)]) + b


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + struct.pack('<I', len(payload) + 5) + payload


def _tlv_main(netcount: int, name: str = 'MAIN') -> bytes:
    return _tlv(0x0a, struct.pack('<H', netcount) + b'\x00\x00\x00\x00' + _cstr(name))


def _tlv_sbr(index: int, netcount: int, name: str) -> bytes:
    """用户 SBR（无参数表）。布局与 13_OB1 SBR_0 逐字节一致。"""
    payload = (bytes([index]) + struct.pack('<H', netcount) + b'\x00\x00\x00\x00'
               + b'\x00' + b'\x00\x00' + _cstr(name) + b'\x00\x00')
    return _tlv(0x0b, payload)


def _tlv_int(index: int, netcount: int, name: str) -> bytes:
    payload = (bytes([index]) + struct.pack('<H', netcount) + b'\x00\x00\x00\x00'
               + _cstr(name) + b'\x00\x00')
    return _tlv(0x0c, payload)


def _tlv_term() -> bytes:
    return _tlv(0x00, b'\x01\x00\x00\x00')


def _tlv_templates_zero(count: int) -> bytes:
    """tag 0x0f：count 个 542B 全零模板（13_OB1 实测形态）。"""
    return _tlv(0x0f, struct.pack('<H', count) + b'\x00' * (542 * count))


# 库 POU 捐块（含 USS 协议库全部 8 个 POU 的记录/目录/模板）
LIB_DONOR = None  # 库捐块路径：含 USS 库 POU 的真实块（如用本工具链 upload 自含库工程的 PLC）


def extract_library(donor_path: str = LIB_DONOR):
    """从捐块提取库 POU 包（用于把 USS 库 POU 嵌入自建块）。

    返回 dict:
      tail_code   — 捐块代码段自首个库 POU 标记（d6 00 01）起到段尾的结构化尾巴
                    （POU 标记 + 记录头 + **明文**记录载荷；组块时按本块种子统一加扰）
      tail_words  — 对应的词数组项（加扰不改长度，原样适用）
      tlv_lib     — 捐块 TLV 中库 POU 目录条目（tag 0x0b/0x0c，索引>0）原文
      tlv_tag09   — tag 0x09 库 GUID 绑定原文
      tlv_tag0f   — tag 0x0f 模板区原文（含库 POU 保护散列——属捐块工程语境，
                    PLC 是否校验未知，见 docs/selfbuilt-block.md 风险清单）
    """
    from blob_codec import split_block, decode_block_blobs, sec2_unpack

    if donor_path is None:
        raise FileNotFoundError(
            "需要库捐块：请先用 upload 从一台含 USS 库工程的 PLC 取回 OB1 块，"
            "再通过 build_ob1.py --donor 传入；或用 --bare 生成不含库的块")
    block = open(donor_path, 'rb').read()
    header, code, sec2 = split_block(block)
    _, records = decode_block_blobs(block)
    tag, plain, _ = sec2_unpack(sec2)

    # 词数组（读到铺满代码段为止）
    words = []
    s = 0
    while s < len(code):
        w = struct.unpack('<H', plain[2 * len(words):2 * len(words) + 2])[0]
        words.append(w)
        s += w
    tlv_off = 2 * len(words)

    # 首个库 POU 标记 d6 00 01 的词索引
    pos = 0
    lib_wi = None
    for i, w in enumerate(words):
        if code[pos:pos + 3] == b'\xd6\x00\x01':
            lib_wi = i
            break
        pos += w
    if lib_wi is None:
        raise ValueError('捐块缺少库 POU 标记 d6 00 01')
    tail_words = words[lib_wi:]
    lib_start = sum(words[:lib_wi])

    # 拆 tail：POU 标记(3B)/记录(9B头+载荷，载荷换明文) —— 用词数组对齐校验
    tail = bytearray()
    p = lib_start
    rec_iter = iter(records)
    wi = lib_wi
    while p < len(code):
        w = words[wi]
        if code[p:p + 3] == b'\xfe\x1e\x44':
            rec = next(rec_iter)
            ln = rec['length']
            assert w == 9 and code[p + 3:p + 5] == struct.pack('>H', ln)
            tail += b'\xfe\x1e\x44' + struct.pack('>H', ln) + b'\x00\x00\x00\x01'
            tail += rec['plain']          # 明文暂存，组块时统一加扰
            # 记录载荷还占后续若干词：跳过
            need = ln
            wi += 1
            p += 9
            while need > 0:
                need -= words[wi]
                wi += 1
                p += words[wi - 1]
        else:
            tail += code[p:p + w]
            p += w
            wi += 1
    assert p == len(code) and wi == len(words)

    # TLV 原文收集
    tlv_lib = []
    tlv_tag09 = tlv_tag0f = None
    pos = tlv_off
    while pos + 5 <= len(plain):
        t = plain[pos]
        ln = struct.unpack('<I', plain[pos + 1:pos + 5])[0]
        if ln < 5 or pos + ln > len(plain):
            break
        raw = plain[pos:pos + ln]
        if t == 0x0b and raw[5] != 0:        # 库 SBR（索引>0）
            tlv_lib.append(raw)
        elif t == 0x0c and raw[5] != 0:      # 库 INT（索引>0）
            tlv_lib.append(raw)
        elif t == 0x09:
            tlv_tag09 = raw
        elif t == 0x0f:
            tlv_tag0f = raw
        pos += ln
    return {'tail_code': bytes(tail), 'tail_words': tail_words,
            'tlv_lib': tlv_lib, 'tlv_tag09': tlv_tag09, 'tlv_tag0f': tlv_tag0f}


def make_sec2_plain(net_sizes, main_name='MAIN', library=None) -> bytes:
    """词数组 + TLV POU 目录（与 build_ob1_block_v2 的代码段严格同构）。

    net_sizes: MAIN 每个网络的指令字节数（s7asm.assemble_with_bounds 给出）。
    """
    words = []
    if net_sizes:
        words.append(7 + net_sizes[0])      # 首词吸收 7B 代码段头
        words += net_sizes[1:]
    else:
        words.append(7)                      # 空 MAIN：词数组首项=头（13_OB1 实测）
    words.append(1)                          # ed (MEND)
    words += [3, 1]                          # d6 00 00 + e9（SBR_0 空）
    if library is not None:
        words += library['tail_words']       # 库 SBR1-5 + INT_0 + 库 INT1-3
    else:
        words += [3, 1]                      # cd 00 00 + e5（INT_0 空）
    wa = b''.join(struct.pack('<H', w) for w in words)

    n_main_chunks = (len(net_sizes) if net_sizes else 1) + 1   # 网络块 + MEND 块
    tlv = _tlv_main(n_main_chunks, main_name)
    tlv += _tlv_sbr(0, 2, 'SBR_0')
    if library is not None:
        for raw in library['tlv_lib']:
            tlv += raw
    tlv += _tlv_int(0, 2, 'INT_0')
    if library is not None and library['tlv_tag09']:
        tlv += library['tlv_tag09']
    tlv += _tlv_term()
    if library is not None and library['tlv_tag0f']:
        tlv += library['tlv_tag0f']
    else:
        tlv += _tlv_templates_zero(3)        # MAIN/SBR_0/INT_0（13_OB1 形态）
    return wa + tlv


def build_ob1_block_v2(main_stream: bytes, net_sizes, library: bool = False,
                       main_name: str = 'MAIN', donor: str = None) -> bytes:
    """MAIN 指令流 + 网络边界 → 元数据完全自洽的 OB1 块。

    library=True 时嵌入捐块的 USS 库 POU（目录+标记+记录，
    记录按本块种子重新加扰）——仅当程序确实 CALL USS_* 时才需要。
    donor 为捐块路径，缺省用模块级 LIB_DONOR。
    注意：捐块记录的库内部 V 地址基于捐块工程的 V 分配，运行语义只对
    相同 V 分配的工程成立（格式一致性不受影响）。详见 docs/selfbuilt-block.md。
    """
    from blob_codec import encode, seed_from_header

    lib = extract_library(donor or LIB_DONOR) if library else None
    sec2_plain = make_sec2_plain(net_sizes, main_name, lib)

    def assemble_code(k0):
        out = bytearray()
        out += CODE_PREFIX + main_stream + MEND + EMPTY_SBR0
        if lib is None:
            out += EMPTY_INT0
        else:
            # 库尾巴自带 cd 0000 e5（INT_0 空壳）与全部库 POU 记录
            tail = lib['tail_code']
            p = 0
            while p < len(tail):
                if tail[p:p + 3] == b'\xfe\x1e\x44':
                    ln = struct.unpack('>H', tail[p + 3:p + 5])[0]
                    plain = tail[p + 9:p + 9 + ln]
                    out += b'\xfe\x1e\x44' + struct.pack('>H', ln) + b'\x00\x00\x00\x01'
                    out += encode(plain, k0)      # 加扰改字节不改长度
                    p += 9 + ln
                elif tail[p] in (0xd6, 0xcd):
                    out += tail[p:p + 3]
                    p += 3
                else:
                    out += tail[p:p + 1]
                    p += 1
        return bytes(out)

    sec2 = sec2_pack(sec2_plain, tag=b'\x06\x00')
    code0 = assemble_code(0)                    # 第一轮：定长度
    total = 36 + len(code0) + len(sec2)
    hdr = bytearray(36)
    hdr[0:2] = b'pp'
    hdr[4] = 0x13                               # 版本
    hdr[5] = 0x08                               # 类型 OB
    hdr[6:8] = struct.pack('>H', 1)             # OB1
    hdr[8:12] = struct.pack('>I', total)
    hdr[16:28] = s7_timestamps()
    hdr[28:32] = struct.pack('>I', len(sec2))   # [28:32] = sec2 长度
    hdr[32:36] = struct.pack('>I', len(code0))  # [32:36] = code 长度
    k0 = seed_from_header(bytes(hdr))
    code = assemble_code(k0)                    # 第二轮：定种子后正式加扰
    assert len(code) == len(code0)
    return bytes(hdr) + code + sec2
