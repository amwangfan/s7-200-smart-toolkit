#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smart_build.py — Micro/WIN SMART .smart 工程文件生成器（导出工程链路）

策略（详见 docs/smart-format-notes.md）：
  * 以 template.smart（R01/DEM）为骨架：系统块、CPU 信息、符号表、状态表、数据块、
    尾部配置段等全部原样字节保留；
  * 仅重写程序块段：MAIN 的网络列表替换为我们的程序（stl2lad cell 模型 → wpyoga
    R01 单元格字节流），SBR_0 / INT_0 整段原样保留；
  * MAIN 的 POU 头、局部符号表、POU 尾部也原样保留（仅网络数与网络字节更新）；
  * 重新 zlib 压缩，重填外层头：盐=00 00、密码散列=全 0（无密码）、未压缩大小。

网络编码依据 wpyoga "Program Block.md" + template.smart 实测校准：
  * 单元格 = 12B 头(00,行,列,03 01,类型u16,00,子类型,右缘竖线,00 00)
             + 记录数u16(=3) + 3 记录×(26B 子记录 + 26B 子记录 + 1B 00 分隔)
             + 01 01 + u16 取值记录数 + 取值记录…
    （子记录 = 24B 数据 + 2B 状态 01 00 空 / 02 02 有值；布局经模板 176B 空网络验证）
  * 触点/线圈标签（' ', '/', 'NOT', 'P', 'N', 'S', 'R'）放在 rec1.u0 的 24B 数据区；
  * 操作数以 02 03 字符串取值记录存放（文档中唯一有完整字节示例的编码；
    绝对地址的 01 03 区域/偏移编码文档不完整——见风险清单）。

用法：
  python3 smart_build.py --model out/sorting.ladder.json -o out/sorting.smart
  python3 smart_build.py --empty 10 -o out/empty10.smart      # 空网络 MAIN（保底链路验证）
  python3 smart_build.py --model ... --verify                 # 生成并自检（解析往返+结构diff）
"""
from __future__ import annotations
import argparse
import json
import os
import struct
import sys
import zlib

_HERE = os.path.dirname(os.path.abspath(__file__))

import smart_parse  # noqa: E402

TEMPLATE = os.path.join(_HERE, '..', 'pkgs', 'Siemens', 'STEP 7-MicroWIN SMART', 'template.smart')

# ---------------------------------------------------------------- 模板定位

class POUSpan:
    """POU 在流内的关键偏移（网络数/网络区/局部符号表/POU 尾）。"""
    def __init__(self):
        self.start = 0
        self.nnet_off = 0      # u16 网络数的偏移
        self.nets_start = 0    # 第一个网络字节
        self.nets_end = 0      # 网络区结束（其后的 00 之前）
        self.symtab_start = 0  # 局部符号表 u16 count
        self.end = 0           # POU 结束


def locate(data: bytes):
    """走查模板流，返回关键跨度：程序块区/各 POU。"""
    r = smart_parse.R(data)
    # 流头
    r.u8(); r.take(4); r.u8(); r.take(8); r.u8()
    r.str16(); r.u8()
    name_off = r.p                          # 项目名 str16 偏移
    proj_name = r.str16()
    r.u8(); r.u8(); r.take(3)
    r.take(1293)                            # 打印机信息
    r.take(65)                              # 时间戳组1
    # 系统块 R01
    sb_start = r.p
    r.u16(); r.take(35 + 2 + 1 + 4 + 4 + 8 + 1 + 120 + 1 + 4 + 4 + 4 + 1 + 4 + 1 + 1 + 1 + 2 + 4 + 4 + 1 + 80 + 16)
    r.take(1 + 8 + 4 + 4 + 4 + 32 + 2)      # R01 附加数据
    r.take(8)                               # 信号板
    nem = r.u32(); r.take(nem * 8)          # 扩展模块
    nrec = r.u32(); r.take(nrec * 8)        # 记录
    sb_end = r.p
    r.take(65)                              # 时间戳组2
    pb_start = r.p
    r.u8()                                  # 程序块版本 02
    npou = r.u16()
    pous = []
    for _ in range(npou):
        sp = POUSpan()
        sp.start = r.p
        r.u8(); r.u16(); r.take(2); r.u16(); r.take(4); r.take(16)
        r.u16()                             # pou ver
        r.str16(); r.u8()                   # name + null
        r.str16(); r.u8()                   # comment + null (R01)
        r.str16()                           # author
        r.take(25)                          # protection
        r.take(32)                          # 2 timestamps
        r.u8()                              # null
        sp.nnet_off = r.p
        nnet = r.u16()
        sp.nets_start = r.p
        for _ in range(nnet):
            r.u16(); r.take(2); r.u16()     # idx, 02 01, ver
            tl = r.u16(); r.take(tl)        # title
            r.u8()
            cl = r.u16(); r.take(cl)        # comment
            r.u8(); r.u8(); r.take(4); r.u8(); r.take(4); r.take(4); r.u8()
            ncell = r.u16()
            for _ in range(ncell):
                r.take(12)
                nrec2 = r.u16()
                r.take(nrec2 * 2 * 26 + (nrec2 - 1))
                r.take(2)                   # 01 01
                nv = r.u16()
                for _ in range(nv):
                    _skip_value(r)
        sp.nets_end = r.p
        r.u8()                              # null after networks
        sp.symtab_start = r.p
        nsym = r.u16()
        for _ in range(nsym):
            r.take(2)                       # 02 00
            nl = r.u16(); r.take(nl)
            r.u8(); r.take(2); r.u8()
            r.take(2 + 1 + 2 + 4 + 4 + 4 + 1)
            cml = r.u16(); r.take(cml)
            r.take(1 + 1 + 7)
        r.take(4 + 4 + 4)                   # 4null + 01.. + 64..
        sp.end = r.p
        pous.append(sp)
    pb_end = r.p
    return {'name_off': name_off, 'proj_name': proj_name,
            'pb_start': pb_start, 'pb_end': pb_end, 'pous': pous,
            'npou': npou, 'sb': (sb_start, sb_end)}


def _skip_value(r: smart_parse.R):
    """跳过单元格尾部的一个取值记录（与 smart_parse.Cell._parse_value 对齐）。"""
    r.u16()                                 # idx
    vt = struct.unpack_from('<H', r.b, r.p)[0]
    if vt not in (0x0300, 0x0301, 0x0302):
        return                              # 裸索引标记（FF FF / 空引脚）
    r.u16()
    for _ in range(3):
        r.u8(); r.take(3)
    if vt == 0x0302:
        r.u16(); n = r.u8(); r.take(n)
    elif vt == 0x0301:
        r.u8(); r.take(3); r.u16(); r.u8(); r.u32()
    elif vt == 0x0300:
        r.take(3); r.u32(); r.u8()
    else:
        raise ValueError(f'未知取值记录类型 {vt:#x} @{r.p}')


# ---------------------------------------------------------------- 单元格编码

CELL_TYPE = {
    'VLINE': 0x00, 'HLINE': 0x01, 'NO': 0x14, 'NC': 0x15, 'NOT': 0x18,
    'EU': 0x19, 'ED': 0x1a, 'COIL': 0x1b, 'SET': 0x1d, 'RESET': 0x20,
    'NOP': 0x23,
}
CELL_SUBTYPE = {'contact': 0x03, 'coil': 0x04, 'line': 0x05, 'hline': 0x05,
                'vline': 0x00, 'dangling': 0x06, 'final': 0x07,
                'box': 0x01, 'boxpart': 0x02}
# 触点/线圈在 rec1.u0 的 24B 数据区里的标签（wpyoga Program Block.md）
CELL_LABEL = {'NO': b' ', 'NC': b'/', 'NOT': b'NOT', 'EU': b'P', 'ED': b'N',
              'COIL': b' ', 'SET': b'S', 'RESET': b'R'}
# 盒指令 → wpyoga 单元格类型码（= s7200.sig 指令ID，见 docs/sig-instructions.tsv）
BOX_TYPE = {'TON': 0x01f4, 'TONR': 0x01f5, 'TOF': 0x01f6, 'TP': 0x01f7,
            'CTU': 0x01f8, 'CTD': 0x01f9, 'CTUD': 0x01fa,
            'MOVW': 0x01a0, 'MOVB': 0x019e, 'MOVD': 0x01a2, 'MOVR': 0x01a6,
            'XMT': 0x00a0, 'RCV': 0x00a1}


def enc_str16(b: bytes) -> bytes:
    return struct.pack('<H', len(b)) + b


def enc_value_string(idx: int, text: str) -> bytes:
    """02 03 符号/字符串取值记录（布局按 wpyoga 文档 398B Always_On 示例：
    idx + 02 03 + 3×(01+3B) 标志组 + 01 00 + 1B 长度 + 内容）。"""
    s = text.encode('gb2312', errors='replace')
    out = struct.pack('<HH', idx, 0x0302)
    out += b'\x01\x00\x00\x00' + b'\x01\x00\x00\x00' + b'\x01\x00\x01\x00'
    out += b'\x01\x00'
    out += bytes([len(s)]) + s
    return out


def enc_value_number(idx: int, val: int) -> bytes:
    """00 03 数值取值记录（按 wpyoga 文档 "the number 5" 示例）。"""
    out = struct.pack('<HH', idx, 0x0300)
    out += b'\x01\x00\x00\x00' + b'\x01\x00\x00\x00' + b'\x01\x00\x01\x00'
    # 3B 类型：01 01 01=bit(0/1) 01 02 01=byte 02 02 01=负byte 01 04 01=int? …
    if val in (0, 1):
        t3 = b'\x01\x01\x01'
    elif -128 <= val < 0:
        t3 = b'\x02\x02\x01'
    elif val < 128:
        t3 = b'\x01\x02\x01'
    elif val < 32768:
        t3 = b'\x01\x04\x01'
    else:
        t3 = b'\x01\x08\x01'
    out += t3 + struct.pack('<i', val) + b'\x00'
    return out


def enc_cell(row: int, col: int, ctype: int, subtype: int, vlines: int = 0,
             label: bytes = b'', values: list[bytes] | None = None,
             box_top: bool = False, box_rows: int = 0) -> bytes:
    """编码一个 R01 单元格（176B 基架 + 可选标签 + 可选取值记录）。"""
    out = bytes([0, row & 0xff, col & 0xff]) + b'\x03\x01'
    out += struct.pack('<H', ctype)
    out += b'\x00'                         # unk0
    out += bytes([subtype & 0xff, vlines & 0xff])
    if box_top or subtype == CELL_SUBTYPE['boxpart']:
        # 盒：byte0 = 02(顶)/00(下部)；byte1 = 3×盒行数（wpyoga 注记，未验证）
        out += bytes([0x02 if box_top else 0x00, (max(box_rows, 1) * 3) & 0xff])
    else:
        out += b'\x00\x00'
    # 3 条记录 × 2 子记录（24B 数据 + 2B 状态），记录间 1B 00
    recs = [(b'', b'\x01\x00')] * 6
    if label:
        d = label[:23]
        recs[2] = (d, b'\x02\x02')         # rec1.u0：触点/线圈标签
    out += struct.pack('<H', 3)
    for i, (d24, st) in enumerate(recs):
        out += d24.ljust(24, b'\x00') + st
        if i % 2 == 1 and i != 5:
            out += b'\x00'
    out += b'\x01\x01'
    vals = values or []
    out += struct.pack('<H', len(vals))
    for v in vals:
        out += v
    return out


def enc_arrow(row: int, col: int, final: bool = False) -> bytes:
    return enc_cell(row, col, 0x0000, 0x07 if final else 0x06)


def _box_pin_value(idx: int, val) -> bytes:
    """盒引脚取值：空值只写索引标记；数字 → 00 03 数值记录；其余 → 02 03 字符串记录。"""
    if val is None or val == '':
        return struct.pack('<H', idx)
    if isinstance(val, int) or (isinstance(val, str) and val.lstrip('-').isdigit()):
        return enc_value_number(idx, int(val))
    return enc_value_string(idx, str(val))


def enc_box_cells(cell: dict) -> list[bytes]:
    """盒单元格（实验性）：顶格（子类型01）+ h-1 个续格（子类型02，同列下一行起）。

    记录槽位（wpyoga 文档）：
      顶格: rec0.u0=盒标题, rec1.u0='EN', rec1.u1='ENO'
      续格 k: rec0.u0=左引脚名, rec0.u1=右引脚名（"第一行左后右，依此类推"）
      取值记录只出现在顶格（FF FF=EN, 01 00..=各引脚，按文档示例）。
    """
    row, col = cell['row'], cell['col']
    h = cell.get('h', 2)
    mn = cell.get('mn', '')
    title = cell.get('title') or mn
    ctype = BOX_TYPE.get(mn.upper(), 0x0023)     # CALL/库调用 → 0x23(NOP) 占位
    pl = cell.get('pins_left', [])
    pr = cell.get('pins_right', [])

    cells = []
    # 顶格
    top = bytes([0, row & 0xff, col & 0xff]) + b'\x03\x01' + struct.pack('<H', ctype)
    top += b'\x00' + bytes([0x01, cell.get('vlines', 0) & 0xff])
    top += bytes([0x02, (max(h, 1) * 3) & 0xff])
    recs = [(b'', b'\x01\x00')] * 6
    recs[0] = (title.encode('gb2312', errors='replace')[:23], b'\x02\x02')
    recs[2] = (b'EN', b'\x02\x02')
    if pl or pr:
        recs[3] = (b'ENO', b'\x02\x02')
    top += struct.pack('<H', 3)
    for i, (d24, st) in enumerate(recs):
        top += d24.ljust(24, b'\x00') + st
        if i % 2 == 1 and i != 5:
            top += b'\x00'
    top += b'\x01\x01'
    # 取值记录数组（只出现在顶格）：FF FF=EN 占位 → 输入引脚(01 00 起)
    # → FF FF=ENO 占位 → 输出引脚(接续编号)。空引脚只写 2B 索引标记。
    # （顺序对齐 wpyoga 文档 ADD_I 示例：FF FF / 01 00 / 02 00 / FF FF / 04 00）
    ins = [(n, v) for n, v in pl[1:]]                  # 跳过 EN
    outs = [(n, v) for n, v in pr[1:]]                 # 跳过 ENO
    entries = []
    entries.append(struct.pack('<H', 0xffff))          # EN
    for i, (nm, val) in enumerate(ins):
        entries.append(_box_pin_value(i + 1, val))
    if outs:
        entries.append(struct.pack('<H', 0xffff))      # ENO
        for j, (nm, val) in enumerate(outs):
            entries.append(_box_pin_value(len(ins) + 2 + j, val))
    top += struct.pack('<H', len(entries))
    for e in entries:
        top += e
    cells.append(top)
    # 续格（引脚行）
    for k in range(1, h):
        crow = row + k
        cont = bytes([0, crow & 0xff, col & 0xff]) + b'\x03\x01' + struct.pack('<H', ctype)
        cont += b'\x00' + bytes([0x02, cell.get('vlines', 0) & 0xff])
        cont += bytes([0x00, (max(h, 1) * 3) & 0xff])
        recs = [(b'', b'\x01\x00')] * 6
        if k - 1 < len(pl) - 1:
            nm, _ = pl[k]
            recs[0] = (str(nm).encode('gb2312', errors='replace')[:23], b'\x02\x02')
        if k - 1 < len(pr) - 1:
            nm, _ = pr[k]
            recs[1] = (str(nm).encode('gb2312', errors='replace')[:23], b'\x02\x02')
        cont += struct.pack('<H', 3)
        for i, (d24, st) in enumerate(recs):
            cont += d24.ljust(24, b'\x00') + st
            if i % 2 == 1 and i != 5:
                cont += b'\x00'
        cont += b'\x01\x01' + b'\x00\x00'
        cells.append(cont)
    return cells


# ---------------------------------------------------------------- 网络编码

def enc_network(net: dict, box_mode: str = 'encode') -> bytes:
    """编码一个网络（R01：02 01 + 04 00 + 标题 + 注释 + … + 单元格）。"""
    idx = net.get('net_no', net.get('index', 0))
    title = (net.get('title') or '').encode('gb2312', errors='replace')
    comment = net.get('comment', b'')
    if isinstance(comment, str):
        comment = comment.encode('gb2312', errors='replace')
    out = struct.pack('<H', idx) + b'\x02\x01' + b'\x04\x00'
    out += enc_str16(title) + b'\x00'
    out += enc_str16(comment)
    out += b'\x01'                          # 网络版本 01（R01/R02）
    out += b'\x00'                          # R01/R02 为 00
    out += b'\x00' * 4
    out += b'\x02'
    out += b'\x00' * 4                      # 书签
    out += b'\x00' * 4
    out += b'\x01'

    cells_out = []
    model_cells = net.get('cells', [])
    if not model_cells:
        cells_out.append(enc_arrow(0, 0, final=True))   # 空网络：单个终止箭头
    else:
        maxrow = 0
        lastcol_at_row = {}
        for c in model_cells:
            t = c['type']
            row, col = c['row'], c['col']
            vv = c.get('vlines', 0)
            maxrow = max(maxrow, row + (c.get('h', 1) - 1) if t == 'BOX' else row)
            lastcol_at_row[row] = max(lastcol_at_row.get(row, -1), col + (c.get('w', 1) - 1))
            if t == 'BOX':
                if box_mode == 'encode':
                    cells_out.extend(enc_box_cells(c))
                continue
            if t == 'HLINE':
                cells_out.append(enc_cell(row, col, 0x0001, 0x05, vv))
                continue
            if t == 'VLINE':
                cells_out.append(enc_cell(row, col, 0x0000, 0x00, vv))
                continue
            ctype = CELL_TYPE.get(t)
            if ctype is None:
                raise ValueError(f'未知单元格类型 {t}')
            st = CELL_SUBTYPE.get(c.get('subtype', ''), 0x03)
            label = CELL_LABEL.get(t, b'')
            vals = []
            op = c.get('operand')
            if op:
                vals.append(enc_value_string(0, str(op)))
            if t in ('SET', 'RESET') and c.get('n') is not None:
                vals.append(enc_value_number(1, int(c['n'])))
            cells_out.append(enc_cell(row, col, ctype, st, vv, label, vals))
        #  dangling 箭头：最后一行、该行最右单元格之后
        arow = max(lastcol_at_row) if lastcol_at_row else 0
        acol = lastcol_at_row.get(arow, -1) + 1
        cells_out.append(enc_arrow(arow, acol))
    out += struct.pack('<H', len(cells_out))
    for cb in cells_out:
        out += cb
    return out


# ---------------------------------------------------------------- 组装

def build(template_path: str, networks: list[dict] | None, out_path: str,
          name: str | None = None, n_empty: int = 0):
    """以 template 为骨架生成 .smart；networks=None → 空网络 MAIN。"""
    raw = open(template_path, 'rb').read()
    magic, verstr = raw[:4], raw[4:16]
    hdr26 = raw[16:42]
    hlen = 20 if magic == b'DEM\0' else 64
    usize = struct.unpack('<I', raw[44 + hlen:48 + hlen])[0]
    data = zlib.decompress(raw[48 + hlen:])
    assert len(data) == usize

    loc = locate(data)
    main = loc['pous'][0]

    # ---- 新 MAIN 网络区
    if networks is None:
        networks = [{'index': i, 'net_no': i, 'title': '', 'comment': b'', 'cells': []}
                    for i in range(max(n_empty, 1))]
    nets_blob = b''
    for i, net in enumerate(networks):
        net = dict(net)
        net['net_no'] = net.get('net_no', i)
        nets_blob += enc_network(net)
    main_new = (data[main.start:main.nnet_off]
                + struct.pack('<H', len(networks))
                + nets_blob
                + data[main.nets_end:main.end])          # 00 + 局部符号表 + 尾 原样

    pb_new = (data[loc['pb_start']:loc['pb_start'] + 3]  # 02 + u16 POU 数
              + main_new
              + b''.join(data[p.start:p.end] for p in loc['pous'][1:]))
    stream_new = data[:loc['pb_start']] + pb_new + data[loc['pb_end']:]

    # ---- 项目名替换（可选；默认用输出文件名，对齐 Micro/WIN 另存行为）
    if name is not None:
        no = loc['name_off']
        old = enc_str16(data[no + 2:no + 2 + struct.unpack('<H', data[no:no + 2])[0]])
        new = enc_str16(name.encode('gb2312', errors='replace'))
        stream_new = stream_new[:no] + new + stream_new[no + len(old):]

    # ---- 外层重组：盐=0、散列=全 0（无密码）、未压缩大小、zlib level 6
    z = zlib.compress(stream_new, 6)
    hdr = magic + verstr + hdr26 + b'\x00\x00' + b'\x00' * hlen + struct.pack('<I', len(stream_new))
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    open(out_path, 'wb').write(hdr + z)
    return len(stream_new), len(hdr + z)


# ---------------------------------------------------------------- 自检

def verify(template_path: str, out_path: str):
    """往返验证：解析生成文件 → 与模板逐节区比对（差异应仅项目名+程序块段）。"""
    raw_t = open(template_path, 'rb').read()
    raw_o = open(out_path, 'rb').read()
    ok = True

    def unpk(raw):
        hlen = 20 if raw[:4] == b'DEM\0' else 64
        return raw[:48 + hlen], zlib.decompress(raw[48 + hlen:]), hlen

    ht, dt, hlen = unpk(raw_t)
    ho, do, _ = unpk(raw_o)
    # 外层头比对：仅未压缩大小可不同
    if ht[:44 + hlen] != ho[:44 + hlen]:
        print('  !! 外层头（魔数/版本/26B/盐/散列位）不一致')
        ok = False
    # 结构定位
    lt = locate(dt)
    lo = locate(do)
    # 逐段比对：程序块之前的段（流头含项目名）与程序块之后必须一致（除项目名）
    pre_t = dt[:lt['pb_start']]
    pre_o = do[:lo['pb_start']]
    if pre_t != pre_o:
        # 允许项目名字段不同
        no = lt['name_off']
        nl_t = struct.unpack('<H', dt[no:no + 2])[0]
        pre_t2 = pre_t[:no] + enc_str16(b'') + pre_t[no + 2 + nl_t:]
        nl_o = struct.unpack('<H', do[no:no + 2])[0]
        pre_o2 = pre_o[:no] + enc_str16(b'') + pre_o[no + 2 + nl_o:]
        if pre_t2 != pre_o2:
            print('  !! 程序块之前的流内容（除项目名外）不一致')
            ok = False
        else:
            print(f'  == 项目名: "{smart_parse.gbk(dt[no+2:no+2+nl_t])}" -> '
                  f'"{smart_parse.gbk(do[no+2:no+2+nl_o])}"（预期内）')
    post_t = dt[lt['pb_end']:]
    post_o = do[lo['pb_end']:]
    if post_t != post_o:
        print('  !! 程序块之后的流内容（符号表/状态表/数据块/CPU信息/尾部）不一致')
        ok = False
    print(f'  程序块: 模板 {lt["pb_end"]-lt["pb_start"]}B -> 生成 {lo["pb_end"]-lo["pb_start"]}B '
          f'（差异仅应在此段）')
    # POU 清单一致
    print(f'  POU 数: {lt["npou"]} -> {lo["npou"]}')
    if lt['npou'] != lo['npou']:
        ok = False
    return ok


def main():
    ap = argparse.ArgumentParser(description='.smart 工程生成器（template.smart 骨架 + 程序块替换）')
    ap.add_argument('--model', help='stl2lad cell 模型 JSON（如 out/sorting.ladder.json）')
    ap.add_argument('--empty', type=int, default=0, help='生成 N 个空网络的 MAIN（保底链路验证）')
    ap.add_argument('-o', '--output', required=True)
    ap.add_argument('--template', default=TEMPLATE)
    ap.add_argument('--name', default=None, help='流内项目名（默认=输出文件基名；空串=保留 template）')
    ap.add_argument('--box-mode', choices=['encode', 'skip'], default='encode',
                    help='盒单元格：encode=按文档实验性编码；skip=盒所在网络退化为空网络')
    ap.add_argument('--verify', action='store_true', help='生成后自检：解析往返 + 结构 diff')
    args = ap.parse_args()

    networks = None
    if args.model:
        model = json.load(open(args.model, encoding='utf-8'))
        pou = model['pous'][0]
        networks = []
        for net in pou['networks']:
            net = dict(net)
            # 盒退化处理：skip 模式下含盒网络只留标题/注释 + STL 注释
            if args.box_mode == 'skip' and any(c['type'] == 'BOX' for c in net.get('cells', [])):
                stl = '\r\n'.join(net.get('stl', []))
                net['comment'] = ('[STL]\r\n' + stl).encode('gb2312', errors='replace')
                net['cells'] = []
            # 标题/注释编码
            if isinstance(net.get('title'), str):
                net['title'] = net['title']
            networks.append(net)
        print(f'[模型] {args.model}: POU {pou["name"]!r} {len(networks)} 网络')
    elif args.empty:
        networks = None
        print(f'[空网络] MAIN × {args.empty} 网络')
    else:
        ap.error('需要 --model 或 --empty')

    name = args.name
    if name is None:
        name = os.path.splitext(os.path.basename(args.output))[0]
    elif name == '':
        name = None                    # 保留 template 内部名

    usize, fsize = build(args.template, networks, args.output, name=name,
                         n_empty=args.empty)
    print(f'[生成] {args.output}: 文件 {fsize}B（解压 {usize}B）')

    if args.verify:
        print('[自检] 解析往返:')
        smart_parse.parse_file(args.output)
        print('[自检] 结构 diff:')
        ok = verify(args.template, args.output)
        print('[自检] ' + ('通过 ✓' if ok else '失败 ✗'))
        sys.exit(0 if ok else 1)


if __name__ == '__main__':
    main()
