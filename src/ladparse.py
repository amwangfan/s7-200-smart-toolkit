#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ladparse.py — S7-200 SMART 程序块 → 梯形图（LAD）结构化网络模型

逆向结论（证据见 docs/ladder-format.md）：
  * 代码段 = [7B fe9c 头][MAIN 网络… ed][d6 NN NN + SBR 网络… e9]…[cd NN NN + INT 网络… e5]…
    库 POU（带密码）的网络不放在明文区，而是包成 `fe 1e 44` XOR 加扰记录，紧跟在其
    POU 标记（d6/cd）之后。
  * sec2（元数据段，zlib）= [u16LE 词数组][TLV 流]。
    词数组逐块给出代码段每个"字节块"的长度（块头+网络/标记/MEND/RET/记录头/记录载荷片），
    累计恰好铺满代码段 → 它就是**网络边界表**（PLC 侧不存行/列，图形由指令流重建，
    blockbuilder FUN_10022b12/FUN_10022e28 的解析路径实证）。
  * TLV：tag 0x0a=MAIN，0x0b=SBR，0x0c=INT（[索引][网络块数 u16LE][u32][参数表][名字 GB2312]），
    tag 0x09=库 GUID 绑定，tag 0x0f=每 POU 542B 模板（保护散列等）。

输出 JSON 模型：pous[] → networks[] → cells[{row,col,type,code,subtype,operand,links}] +
  vlinks[{col,row0,row1}]（col 右缘的竖线）+ boxes（type=box，含 pins）。

用法：
  python3 ladparse.py <block.bin> [-o out.json]
"""
from __future__ import annotations
import os
import re
import struct
import sys
import json

_HERE = os.path.dirname(os.path.abspath(__file__))

from blob_codec import split_block, decode_block_blobs, sec2_unpack  # noqa: E402
import s7dec  # noqa: E402

# ------------------------------------------------------------------ 常量

# wpyoga/SIG 的 LAD 单元格类型码（交叉印证：docs/bytecode-encoding.md §7）
CELL = {
    'VLINE': 0x00,   # 竖线/箭头
    'HLINE': 0x01,   # 横线
    'NO':    0x14,   # 常开触点 -| |-
    'NC':    0x15,   # 常闭触点 -|/|-
    'NOT':   0x18,   # 取反
    'EU':    0x19,   # 上升沿 -|P|-
    'ED':    0x1a,   # 下降沿 -|N|-
    'COIL':  0x1b,   # 输出线圈 -( )-
    'SET':   0x1d,   # 置位线圈 -(S)-
    'RESET': 0x20,   # 复位线圈 -(R)-
}

# 紧凑位逻辑 op → (名称, 触点极性)
COMPACT_OP = {0: ('LD', 0), 1: ('LDN', 1), 2: ('A', 0), 3: ('AN', 1),
              4: ('O', 0), 5: ('ON', 1), 6: ('=', 0)}

PARAM_DIR = {0: 'IN', 1: 'IN_OUT', 2: 'OUT', 3: 'VAR', 4: 'EXTERN'}
PARAM_FMT = {0: 'SIGNED', 1: 'UNSIGNED', 2: 'HEX', 3: 'BINARY', 4: 'REAL',
             5: 'ASCII', 6: 'STRING', 7: 'TIME', 8: 'BIT', 9: 'NONE'}


def _gbk(b: bytes) -> str:
    return b.decode('gb2312', errors='replace')


# ------------------------------------------------------------------ 指令解码

class Instr:
    __slots__ = ('off', 'mn', 'ops', 'raw', 'size')

    def __init__(self, off, mn, ops, raw, size):
        self.off, self.mn, self.ops, self.raw, self.size = off, mn, ops, raw, size

    def __repr__(self):
        return f'{self.mn} {",".join(map(str, self.ops))}'


class NetReader(s7dec.Reader):
    pass


# 比较触点：^(LD|A|O)(B|W|D|R|S)(=|<>|>=|<=|>|<)$ —— LAD 中是比较触点单元而非盒
CMP_RE = re.compile(r'^(LD|A|O)([BWDRS])(=|<>|>=|<=|>|<)$')

# 比较指令 → sig LAD 单元格类型码（s7200.sig "LAD单元格" 列；A/O 变体与 LD 同码）
CMP_CELL = {
    'B=': 0xaa, 'B<>': 0xab, 'B>=': 0xac, 'B<=': 0xad, 'B>': 0xae, 'B<': 0xaf,
    'W=': 0xb0, 'W<>': 0xb1, 'W>=': 0xb2, 'W<=': 0xb3, 'W>': 0xb4, 'W<': 0xb5,
    'D=': 0xb6, 'D<>': 0xb7, 'D>=': 0xb8, 'D<=': 0xb9, 'D>': 0xba, 'D<': 0xbb,
    'R=': 0xbc, 'R<>': 0xbd, 'R>=': 0xbe, 'R<=': 0xbf, 'R>': 0xc0, 'R<': 0xc1,
    'S=': 0xc2, 'S<>': 0xc3,
}


def decode_network(buf: bytes):
    """解码一个网络字节块为指令列表。直接复用 s7dec 的全指令格式机。"""
    r = NetReader(buf)
    out = []
    while r.left() > 0:
        off = r.p
        try:
            o, mn, ops, aux = s7dec._step(r, off)
        except (IndexError, ValueError):
            out.append(Instr(off, '<截断>', [], None, r.p - off))
            break
        if mn == '<库记录fe1e44>':
            break
        if mn == 'CALL' and ops and str(ops[0]).startswith('<') :  # 库盒调用 fe 23
            sub = int(str(ops[0]).split(':')[1].rstrip('>'))
            out.append(Instr(off, 'CALL_LIB', [sub] + list(ops[1:]), None, r.p - off))
            continue
        if mn in ('CALL', 'SBR', 'INT', 'JMP', 'LBL', 'NOP') and ops:
            ops = [int(ops[0])]                       # F/G 格式：保持旧版 int 类型（POU 号查表用）
        out.append(Instr(off, mn, list(ops), None, r.p - off))
    return out


# ------------------------------------------------------------------ STL → LAD 布局

class Expr:
    """触点表达式树：leaf / and / or。neg=True 常闭，edge='P'/'N' 沿，notc=NOT 单元。
    cmp=(mn, op0, op1) 时为比较触点（LDB=/LDW>=…）。"""
    __slots__ = ('kind', 'operand', 'neg', 'children', 'edge', 'notc', 'cmp')

    def __init__(self, kind, operand=None, neg=False, children=None, edge=None, notc=False, cmp=None):
        self.kind, self.operand, self.neg = kind, operand, neg
        self.children = children or []
        self.edge, self.notc, self.cmp = edge, notc, cmp

    def height(self):
        if self.kind == 'leaf':
            return 1
        if self.kind == 'and':
            return max(c.height() for c in self.children)
        return sum(c.height() for c in self.children)  # or

    def __repr__(self):
        if self.kind == 'leaf':
            if self.cmp:
                return f'[CMP {self.cmp[1]} {self.cmp[0]} {self.cmp[2]}]'
            m = ('|/' if self.neg else '| ') if not self.edge else self.edge
            return f'[{m} {self.operand}]'
        return f'({self.kind.upper()} {" ".join(map(repr, self.children))})'


class Output:
    """输出单元：coil / set / reset / box。"""
    __slots__ = ('kind', 'operand', 'extra', 'box')

    def __init__(self, kind, operand=None, extra=None, box=None):
        self.kind, self.operand, self.extra, self.box = kind, operand, extra, box


def split_rungs(instrs):
    """把一个网络的指令流切成若干"支路"(rung)：
    每条支路 = 一串触点逻辑 + 一到多个输出（线圈/置复位/盒）。
    规则（与 Micro/WIN 上传重建一致）：
      - LD/LDN 开启新触点串；若当前支路已有输出/盒 → 新支路。
      - 栈底为空时的 A/AN/O/ON 视作 LD/LDN（编译器接受 TON 后直接跟 A Txx）。
      - =/S/R 不中断能流（串联多输出）；TON/CALL 等盒终止能流。
    """
    rungs = []
    cur = []
    has_out = False
    has_box = False

    def flush():
        nonlocal cur, has_out, has_box
        if cur:
            rungs.append(cur)
        cur, has_out, has_box = [], False, False

    for ins in instrs:
        cm = CMP_RE.match(ins.mn)
        cmp_kind = cm.group(1) if cm else None      # 'LD'/'A'/'O'
        if ins.mn in ('LD', 'LDN') or cmp_kind == 'LD':
            if has_out or has_box:
                flush()
            cur.append(ins)
        elif ins.mn in ('A', 'AN', 'O', 'ON') or cmp_kind in ('A', 'O'):
            if has_box:
                flush()
                # 视作 LD/LDN（A→LD，AN→LDN；O/ON 在栈空时亦同；比较触点同理）
                if cmp_kind:
                    cur.append(Instr(ins.off, 'LD' + ins.mn[1:], ins.ops, ins.raw, ins.size))
                else:
                    mn2 = {'A': 'LD', 'AN': 'LDN', 'O': 'LD', 'ON': 'LDN'}[ins.mn]
                    cur.append(Instr(ins.off, mn2, ins.ops, ins.raw, ins.size))
            else:
                cur.append(ins)
        elif ins.mn in ('=', 'S', 'R'):
            cur.append(ins)
            has_out = True
        elif ins.mn in ('EU', 'ED', 'NOT', 'ALD', 'OLD', 'LPS', 'LRD', 'LPP', 'LDS'):
            cur.append(ins)
        else:
            # 盒指令（MOV/运算/逻辑/移位/转换/字符串/表/通讯/定时器/计数器/CALL…）终止能流
            cur.append(ins)
            has_box = True
    flush()
    return rungs


def build_tree(rung):
    """把支路的触点指令堆栈求值为表达式树；返回 (tree, outputs)。"""
    stack = []  # (Expr, lps_flag)
    outputs = []
    logic_stack = []  # 表达式栈（LPS 复制栈也用它）

    for ins in rung:
        mn = ins.mn
        cm = CMP_RE.match(mn)
        if cm:                                      # 比较触点（LDB=/AW>=/OD< …）
            leaf = Expr('leaf', cmp=(mn, ins.ops[0] if len(ins.ops) > 0 else '',
                                     ins.ops[1] if len(ins.ops) > 1 else ''))
            ck = cm.group(1)
            if ck == 'LD' or not logic_stack:
                logic_stack.append(leaf)            # 栈空时 A/O 类比较按 LD 处理
            elif ck == 'A':
                top = logic_stack.pop()
                logic_stack.append(Expr('and', children=[top, leaf]))
            else:
                top = logic_stack.pop()
                logic_stack.append(Expr('or', children=[top, leaf]))
        elif mn in ('LD', 'LDN'):
            logic_stack.append(Expr('leaf', ins.ops[0], neg=(mn == 'LDN')))
        elif mn in ('A', 'AN'):
            leaf = Expr('leaf', ins.ops[0], neg=(mn == 'AN'))
            if not logic_stack:
                logic_stack.append(leaf); continue
            top = logic_stack.pop()
            logic_stack.append(Expr('and', children=[top, leaf]))
        elif mn in ('O', 'ON'):
            leaf = Expr('leaf', ins.ops[0], neg=(mn == 'ON'))
            if not logic_stack:
                logic_stack.append(leaf); continue
            top = logic_stack.pop()
            logic_stack.append(Expr('or', children=[top, leaf]))
        elif mn == 'ALD':
            if len(logic_stack) < 2:                # 防御：坏 STL 不崩（root cause 见 docs）
                continue
            b = logic_stack.pop(); a = logic_stack.pop()
            logic_stack.append(Expr('and', children=[a, b]))
        elif mn == 'OLD':
            if len(logic_stack) < 2:
                continue
            b = logic_stack.pop(); a = logic_stack.pop()
            logic_stack.append(Expr('or', children=[a, b]))
        elif mn == 'EU':
            if not logic_stack:
                continue
            top = logic_stack.pop()
            logic_stack.append(Expr('and', children=[top, Expr('leaf', edge='P')]))
        elif mn == 'ED':
            if not logic_stack:
                continue
            top = logic_stack.pop()
            logic_stack.append(Expr('and', children=[top, Expr('leaf', edge='N')]))
        elif mn == 'NOT':
            if not logic_stack:
                continue
            top = logic_stack.pop()
            logic_stack.append(Expr('and', children=[top, Expr('leaf', notc=True)]))
        elif mn == 'LPS':
            if logic_stack:
                logic_stack.append(logic_stack[-1])
        elif mn == 'LRD':
            pass  # 复制读：布局上不变
        elif mn == 'LPP':
            if len(logic_stack) > 1:
                logic_stack.pop()
        elif mn == 'LDS':
            logic_stack.append(logic_stack[max(0, len(logic_stack) - 1 - (ins.ops[0] if ins.ops else 0))])
        elif mn == '=':
            outputs.append(Output('coil', ins.ops[0]))
        elif mn == 'S':
            outputs.append(Output('set', ins.ops[0], extra=ins.ops[1]))
        elif mn == 'R':
            outputs.append(Output('reset', ins.ops[0], extra=ins.ops[1]))
        elif mn in ('TON', 'TONR', 'TOF', 'TP'):
            t = ins.ops[0]
            pt = ins.ops[1]
            t = 'T' + t[1:] if t.startswith('#') else t
            pt = pt[1:] if pt.startswith('#') else pt
            outputs.append(Output('box', box={'mn': mn, 't': t, 'pt': pt}))
        elif mn == 'CALL':
            outputs.append(Output('box', box={'mn': 'CALL', 'pou': ins.ops[0],
                                              'params': ins.ops[1:]}))
        elif mn == 'CALL_LIB':
            outputs.append(Output('box', box={'mn': 'CALL_LIB', 'pou': ins.ops[0],
                                              'params': ins.ops[1:]}))
        elif mn.startswith('MOV'):
            outputs.append(Output('box', box={'mn': mn, 'params': ins.ops}))
        else:
            outputs.append(Output('box', box={'mn': mn, 'params': ins.ops}))
    tree = logic_stack[-1] if logic_stack else None
    return tree, outputs


# 盒尺寸（单位：网格列/行）
def box_geom(out, pininfo):
    """返回 (w_cols, h_rows, pins_left, pins_right)。pins_* = [(name, value)]。"""
    bx = out.box
    if bx['mn'] in ('TON', 'TONR', 'TOF', 'TP'):
        return 2, 2, [('IN', ''), ('PT', str(bx['pt']))], []
    if bx['mn'] in ('CALL', 'CALL_LIB'):
        params = bx.get('params', [])
        names = pininfo  # 声明顺序的参数名+方向
        pl, pr = [('EN', '')], [('ENO', '')]
        # 逐一配对（声明顺序）
        left, right = [], []
        for i, val in enumerate(params):
            nm, dr = (names[i] if i < len(names) else (f'p{i}', 'IN'))
            (left if dr in ('IN', 'IN_OUT') else right).append((nm, str(val)))
        pl += left
        pr += right
        h = max(len(pl), len(pr)) 
        w = 3
        return w, h, pl, pr
    return 2, 2, [('EN', '')], [('ENO', '')]


def layout_network(instrs, pin_resolver):
    """网络 → 网格模型。pin_resolver(pou_index) → 参数声明顺序 [(name,dir)]。

    返回 dict(cells, vlinks, cols, rows, rungs_dump)。
    网格约定：每个 cell 占 (row,col)；vlinks = (col,row0,row1) 表示 col 右缘
    从 row0 到 row1 的竖线（即 wpyoga "右侧竖线位图" 的展开形式）。
    """
    cells = []
    vlinks = []
    rungs_dump = []

    def layout_expr(node, x, y, suppress_l=False, suppress_r=False):
        """在 (x,y) 放置表达式，返回宽度。竖线记在 vlinks。"""
        if node is None:
            return 0
        if node.kind == 'leaf':
            if node.cmp:
                mn, op0, op1 = node.cmp
                cm = CMP_RE.match(mn)
                rel = (cm.group(2) if cm else '') + (cm.group(3) if cm else '')
                cells.append({'row': y, 'col': x, 'type': 'CMP',
                              'code': CMP_CELL.get(rel, 0xaa), 'subtype': 'contact',
                              'operand': f'{op0} {mn[2:] if mn.startswith(("LD","A","O")) else mn} {op1}',
                              'mn': mn, 'op0': str(op0), 'op1': str(op1)})
                return 1
            if node.edge == 'P':
                t, code = 'EU', CELL['EU']
            elif node.edge == 'N':
                t, code = 'ED', CELL['ED']
            elif node.notc:
                t, code = 'NOT', CELL['NOT']
            elif node.neg:
                t, code = 'NC', CELL['NC']
            else:
                t, code = 'NO', CELL['NO']
            cells.append({'row': y, 'col': x, 'type': t, 'code': code,
                          'subtype': 'contact', 'operand': node.operand or ''})
            return 1
        if node.kind == 'and':
            xx = x
            for c in node.children:
                xx += layout_expr(c, xx, y)
            return xx - x
        # or
        hs = [c.height() for c in node.children]
        yy = y
        widths = []
        for i, c in enumerate(node.children):
            # 边列与父 OR 重合的子 OR：抑制其边缘竖线（父代画通长竖线）
            sup_l = c.kind == 'or'
            sup_r = c.kind == 'or'
            w = layout_expr(c, x, yy, suppress_l=sup_l, suppress_r=sup_r)
            widths.append(w)
            yy += hs[i]
        wmax = max(widths)
        # 短支路右侧补横线
        yy = y
        for i, c in enumerate(node.children):
            if widths[i] < wmax:
                for xx in range(x + widths[i], x + wmax):
                    cells.append({'row': yy, 'col': xx, 'type': 'HLINE',
                                  'code': CELL['HLINE'], 'subtype': 'line', 'operand': ''})
            yy += hs[i]
        htot = sum(hs)
        # 左右竖线（x==0 时左侧是电源母线，不画）
        if x > 0 and not suppress_l:
            vlinks.append({'col': x - 1, 'row0': y, 'row1': y + htot - 1})
        if not suppress_r:
            vlinks.append({'col': x + wmax - 1, 'row0': y, 'row1': y + htot - 1})
        return wmax

    y = 0
    maxcol = 0
    for rung in split_rungs(instrs):
        tree, outputs = build_tree(rung)
        rungs_dump.append({'expr': repr(tree), 'outputs': [o.kind if o.kind != 'box' else o.box['mn'] for o in outputs]})
        w = layout_expr(tree, 0, y) if tree else 0
        x = w
        rh = tree.height() if tree else 1
        for out in outputs:
            if out.kind == 'coil':
                cells.append({'row': y, 'col': x, 'type': 'COIL', 'code': CELL['COIL'],
                              'subtype': 'coil', 'operand': out.operand})
                x += 1
            elif out.kind == 'set':
                cells.append({'row': y, 'col': x, 'type': 'SET', 'code': CELL['SET'],
                              'subtype': 'coil', 'operand': out.operand, 'n': out.extra})
                x += 1
            elif out.kind == 'reset':
                cells.append({'row': y, 'col': x, 'type': 'RESET', 'code': CELL['RESET'],
                              'subtype': 'coil', 'operand': out.operand, 'n': out.extra})
                x += 1
            else:  # box
                pins = pin_resolver(out.box) if pin_resolver else []
                bw, bh, pl, pr = box_geom(out, pins)
                cells.append({'row': y, 'col': x, 'type': 'BOX', 'code': 0x23,
                              'subtype': 'box', 'w': bw, 'h': bh,
                              'mn': out.box['mn'],
                              'title': out.box.get('title') or '',
                              't': out.box.get('t'), 'pt': out.box.get('pt'),
                              'pou': out.box.get('pou'),
                              'pins_left': pl, 'pins_right': pr})
                x += bw
                rh = max(rh, bh)   # 盒高度计入支路高度
        maxcol = max(maxcol, x)
        y += rh + 1  # 支路间空一行
    rows = max(0, y - 1)
    return {'cells': cells, 'vlinks': vlinks, 'cols': maxcol, 'rows': rows,
            'rungs': rungs_dump}


# ------------------------------------------------------------------ 块解析

def parse_block(path):
    block = open(path, 'rb').read()
    header, code, sec2 = split_block(block)
    k0, records = decode_block_blobs(block)
    tag, plain, _ = sec2_unpack(sec2)

    # ---- 词数组（网络边界表）
    words = []
    s = 0
    while s < len(code):
        w = struct.unpack('<H', plain[2 * len(words):2 * len(words) + 2])[0]
        words.append(w)
        s += w
    tlv_off = 2 * len(words)

    # ---- TLV：POU 目录
    pous_meta = {}   # (kind, index) → dict
    pos = tlv_off
    while pos + 5 <= len(plain):
        t = plain[pos]
        ln = struct.unpack('<I', plain[pos + 1:pos + 5])[0]
        if ln < 5 or pos + ln > len(plain):
            break
        payload = plain[pos + 5:pos + ln]
        if t == 0x0a:  # MAIN
            netchk = struct.unpack('<H', payload[:2])[0]
            nlen = payload[6]
            name = _gbk(payload[7:7 + nlen])
            pous_meta[('main', 0)] = {'name': name, 'chunks': netchk, 'params': []}
        elif t in (0x0b, 0x0c):  # SBR / INT
            idx = payload[0]
            netchk = struct.unpack('<H', payload[1:3])[0]
            params = []
            if t == 0x0b:
                # SBR 参数表（FUN_10021923 路径）：u32 后 = u8 + u16 count + count × (cstr, u32, u8)
                p = 3 + 4
                p += 1  # 恒 0 字节
                cnt = struct.unpack('<H', payload[p:p + 2])[0]
                p += 2
                for _ in range(cnt):
                    nl = payload[p]
                    nm = _gbk(payload[p + 1:p + 1 + nl])
                    p += 1 + nl
                    u32 = struct.unpack('<I', payload[p:p + 4])[0]
                    p += 4
                    t8 = payload[p]
                    p += 1
                    params.append({'name': nm, 'u32': u32,
                                   'dir': PARAM_DIR.get((t8 >> 4) & 0xf, '?'),
                                   'fmt': PARAM_FMT.get(t8 & 0xf, '?')})
                params = list(reversed(params))  # sec2 逆序存储 → 声明顺序
            else:
                p = 3 + 4  # INT：无参数表，u32 后直接名字
            nl = payload[p]
            name = _gbk(payload[p + 1:p + 1 + nl])
            kind = 'sbr' if t == 0x0b else 'int'
            pous_meta[(kind, idx)] = {'name': name, 'chunks': netchk,
                                      'params': params}
        pos += ln

    # ---- 走查代码段（词数组与字节流锁步）
    pou_list = []
    wi = 0
    coff = 0
    cur_pou = None
    lib_pou = None

    def new_pou(kind, index):
        nonlocal cur_pou
        meta = pous_meta.get((kind, index), {'name': f'{kind.upper()}_{index}', 'params': []})
        cur_pou = {'type': kind, 'index': index, 'name': meta['name'],
                   'params': meta.get('params', []), 'networks': []}
        pou_list.append(cur_pou)

    while wi < len(words):
        w = words[wi]
        chunk = code[coff:coff + w]
        if chunk[:2] == b'\xfe\x9c':  # 代码段头 + MAIN 首个网络
            new_pou('main', 0)
            body = chunk[7:]
            cur_pou['networks'].append(decode_network(body))
        elif chunk == b'\xed':
            pass  # MEND
        elif chunk[:1] in (b'\xd6', b'\xcd') and len(chunk) == 3:
            kind = 'sbr' if chunk[0] == 0xd6 else 'int'
            new_pou(kind, chunk[2] | (chunk[1] << 8))
        elif chunk in (b'\xe9', b'\xe5', b'\xea'):
            pass  # RET / RETI / CRET
        elif chunk[:3] == b'\xfe\x1e\x44':  # 库 POU 记录：头 9B + 载荷（吃后续词）
            ln = struct.unpack('>H', chunk[3:5])[0]
            need = ln
            wi += 1
            coff += w
            payload_off = coff
            while need > 0 and wi < len(words):
                need -= words[wi]
                wi += 1
                coff += words[wi - 1]
            enc = code[payload_off:payload_off + ln]
            from blob_codec import decode
            plain_rec = decode(enc, k0)
            if cur_pou is not None:
                cur_pou['library_record'] = {'length': ln, 'plain': plain_rec.hex()}
                cur_pou['protected'] = True
                # 记录明文 = 库 POU 的指令流（无网络边界表，整流反汇编）
                try:
                    lib_instrs = decode_network(plain_rec)
                    cur_pou['library_stl'] = [
                        f'{i.mn} {" ".join(map(str, i.ops))}'.strip() for i in lib_instrs]
                except Exception:
                    pass
            continue
        else:  # 普通网络块
            if cur_pou is not None:
                cur_pou['networks'].append(decode_network(chunk))
        wi += 1
        coff += w

    # ---- 布局
    def pin_resolver_factory(pou):
        def resolver(box):
            # 盒参数（声明顺序）：库 POU 用 sec2 参数表
            if box['mn'] in ('CALL', 'CALL_LIB'):
                idx = box['pou']
                meta = pous_meta.get(('sbr', idx)) or pous_meta.get(('int', idx))
                if meta:
                    box['title'] = meta['name']
                    return [(p['name'], p['dir']) for p in meta.get('params', [])]
            return []
        return resolver

    for pou in pou_list:
        resolver = pin_resolver_factory(pou)
        for i, instrs in enumerate(pou['networks']):
            model = layout_network(instrs, resolver)
            model['index'] = i
            model['stl'] = [f'{ins.mn} {" ".join(map(str, ins.ops))}'.strip() for ins in instrs]
            pou['networks'][i] = model

    return {'block': os.path.basename(path), 'seed': k0,
            'code_len': len(code), 'words': words, 'pous': pou_list}


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('block')
    ap.add_argument('-o', '--output')
    args = ap.parse_args()
    model = parse_block(args.block)
    txt = json.dumps(model, ensure_ascii=False, indent=1)
    if args.output:
        open(args.output, 'w', encoding='utf-8').write(txt)
        print(f'写出 {args.output}')
    # 摘要
    for pou in model['pous']:
        nns = len(pou['networks'])
        lib = ' [库·加密记录]' if pou.get('protected') else ''
        print(f"POU {pou['type']} {pou['index']} {pou['name']!r}: {nns} 网络{lib}")


if __name__ == '__main__':
    main()
