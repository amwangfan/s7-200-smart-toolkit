#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""stl2lad.py — S7-200 SMART STL 文本 → 梯形图 cell 模型(JSON) → SVG（正向）

与 ladder-re 的 ladparse.py（反向：块 blob → 模型）共用同一份布局器与 schema：
  * 本文件把 STL 文本解析成 ladparse.Instr 指令流，然后直接复用
    ladparse.split_rungs / build_tree / layout_network 生成 cell 模型，
    复用 ladrender.render 出 SVG —— 正反向的模型/schema/渲染完全一致。
  * 额外对齐 wpyoga cell 格式（tools/s7-200-smart-project-file/doc/Program Block.md）：
    每个 cell 增补 `vlines`（右侧竖线位图 bit0=向上 bit1=向下，即文档 01/02/03），
    每个网络增补 `net_no`/`title`（来自 `// 网络N：标题` 注释）。

网络划分：以 `// 网络N：标题` 注释为准；注释之前的指令归入上一网络（或第 0 网络）。

用法：
  python3 stl2lad.py progs/sorting.stl                 # → out/sorting.ladder.svg + .json
  python3 stl2lad.py progs/sorting.stl -o x.svg --json x.json
"""
from __future__ import annotations
import os
import re
import sys
import json

_HERE = os.path.dirname(os.path.abspath(__file__))

import ladparse  # noqa: E402  (复用 Instr / split_rungs / build_tree / layout_network / CELL)
import ladrender  # noqa: E402

# ---------------------------------------------------------------- 助记符表

# 位逻辑（1 个位操作数）
_BIT1 = ('LD', 'LDN', 'A', 'AN', 'O', 'ON', '=')
# 无操作数
_NOOP = ('EU', 'ED', 'NOT', 'ALD', 'OLD', 'LPS', 'LRD', 'LPP', 'NOP', 'MEND',
         'RET', 'CRET', 'RETI', 'CRETI', 'STOP', 'END', 'AENO', 'NEXT', 'WDR',
         'SCRE', 'CSCRE')
# 置位/复位（位, 数量）
_SR = ('S', 'R', 'SI', 'RI')
# 定时器/计数器（号, 预设值）
_TIMER = ('TON', 'TONR', 'TOF', 'TP', 'CTU', 'CTD', 'CTUD')
# 盒指令（≥2 操作数，按盒渲染）
_BOXMN = ('MOVB', 'MOVW', 'MOVD', 'MOVR', 'MOVBI', 'MOVWI', 'BIR', 'BIW',
          'ADDI', 'SUBI', 'MULI', 'DIVI', 'ADDR', 'SUBR', 'MULR', 'DIVR',
          'INCB', 'INCW', 'INCD', 'DECB', 'DECW', 'DECD',
          'ANDB', 'ANDW', 'ANDD', 'ORB', 'ORW', 'ORD', 'XORB', 'XORW', 'XORD',
          'INVB', 'INVW', 'INVD', 'SLB', 'SLW', 'SLD', 'SRB', 'SRW', 'SRD',
          'RLB', 'RLW', 'RLD', 'RRB', 'RRW', 'RRD', 'SHRB',
          'LDB', 'AB', 'OB', 'LDW', 'AW', 'OW', 'LDD', 'AD', 'OD', 'LDR', 'AR', 'OR',
          'XMT', 'RCV', 'NETR', 'NETW', 'GPA', 'SPA', 'HDEF', 'PLS', 'PID')

# 库指令引脚表（声明顺序），用于 CALL 盒的引脚名/方向；缺省回落 inNNNN/outNNNN
PIN_TABLE = {
    'USS_INIT': [('Mode', 'IN'), ('Baud', 'IN'), ('Port', 'IN'), ('Active', 'IN'),
                 ('Done', 'OUT'), ('Error', 'OUT')],
    'USS_CTRL': [('RUN', 'IN'), ('OFF2', 'IN'), ('OFF3', 'IN'), ('F_ACK', 'IN'),
                 ('DIR', 'IN'), ('Drive', 'IN'), ('Type', 'IN'), ('Speed_SP', 'IN'),
                 ('Resp_R', 'OUT'), ('Error', 'OUT'), ('Status', 'OUT'),
                 ('Speed', 'OUT'), ('Run_EN', 'OUT'), ('D_Dir', 'OUT'),
                 ('Inhibit', 'OUT'), ('Fault', 'OUT')],
    'USS_RPM_X': [('XMTREQ', 'IN'), ('Drive', 'IN'), ('Param', 'IN'), ('Index', 'IN'),
                  ('DB_Ptr', 'IN'), ('Done', 'OUT'), ('Error', 'OUT'), ('Value', 'OUT')],
    'USS_WPM_X': [('XMTREQ', 'IN'), ('EEPROM', 'IN'), ('Drive', 'IN'), ('Param', 'IN'),
                  ('Index', 'IN'), ('Value', 'IN'), ('DB_Ptr', 'IN'),
                  ('Done', 'OUT'), ('Error', 'OUT')],
}

# 网络划分：`// 网络N：标题` 注释 或 Micro/WIN 导出的裸 `Network N` 行（标题取紧随的 // 注释）
_NET_RE = re.compile(r'^\s*(?://\s*)?(?:网络|Network)\s*(\d+)\s*[：:：\-]?\s*(.*)$', re.IGNORECASE)


def _num(s):
    """能转 int 就转（保持与 ladparse 二进制路径的 JSON 类型一致）。"""
    try:
        return int(s, 0)
    except ValueError:
        return s


# ---------------------------------------------------------------- STL 解析

def parse_stl(text):
    """STL 文本 → [{'net_no', 'title', 'instrs': [Instr]}]。"""
    nets = []
    cur = None

    def ensure():
        nonlocal cur
        if cur is None:
            cur = {'net_no': len(nets), 'title': '', 'instrs': []}
        return cur

    for ln, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line:
            continue
        m = _NET_RE.match(line)
        if m:  # 新网络
            if cur is not None and cur['instrs']:
                nets.append(cur)
            cur = {'net_no': int(m.group(1)), 'title': m.group(2).strip(), 'instrs': []}
            continue
        if line.startswith('//'):
            # 裸 Network N 形式：紧随的首条注释作为网络标题
            if cur is not None and not cur['instrs'] and not cur['title']:
                cur['title'] = line[2:].strip()
            continue
        line = line.split('//', 1)[0].strip()  # 行尾注释
        if not line:
            continue
        parts = line.split(None, 1)
        mn = parts[0].upper()
        ops = [o.strip() for o in parts[1].split(',')] if len(parts) > 1 else []
        net = ensure()
        if mn in _NOOP:
            net['instrs'].append(ladparse.Instr(ln, mn, [], None, 1))
        elif ladparse.CMP_RE.match(mn):
            # 比较触点（LDB=/LDW>=/AR<…）：操作数原样保留（地址/字面量/实数）
            net['instrs'].append(ladparse.Instr(ln, mn, ops, None, 1 + len(ops)))
        elif mn in _TIMER:
            # TON/TOF...: 操作数保持字符串（build_tree 会处理 '#' 前缀）
            net['instrs'].append(ladparse.Instr(ln, mn, ops, None, 1 + len(ops)))
        elif mn in _BIT1 or mn in _SR or mn == 'LDS':
            ops = [_num(o) for o in ops]
            net['instrs'].append(ladparse.Instr(ln, mn, ops, None, 1 + len(ops)))
        elif mn == 'CALL':
            # CALL POU, p0, p1, ... —— pou 名保留字符串，参数原样保留
            # 库盒（USS_*）约定与 s7asm.enc_call_lib_text 一致：
            # STL 形式的首个参数是盒子的 EN（编译时丢弃，不占调用参数）
            target = ops[0].upper() if ops else ''
            args = ops[1:]
            if target in PIN_TABLE and len(args) == len(PIN_TABLE[target]) + 1:
                args = args[1:]
            ops = [ops[0]] + args if ops else ops
            net['instrs'].append(ladparse.Instr(ln, mn, ops, None, 1 + len(ops)))
        elif mn in _BOXMN:
            net['instrs'].append(ladparse.Instr(ln, mn, [_num(o) for o in ops], None, 1 + len(ops)))
        else:
            # 未知助记符：不丢，按盒占位（schema 0x23 NOP 盒），并在模型里留痕
            net['instrs'].append(ladparse.Instr(ln, mn, [_num(o) for o in ops], None, 1 + len(ops)))
    if cur is not None and cur['instrs']:
        nets.append(cur)
    return nets


# ---------------------------------------------------------------- 引脚解析

def make_pin_resolver(warnings):
    def resolver(box):
        if box['mn'] == 'CALL':
            pou = str(box['pou'])
            box['title'] = pou
            pins = PIN_TABLE.get(pou.upper())
            if pins is None:
                n = len(box.get('params', []))
                pins = [(f'in{i:04d}', 'IN') for i in range(n)]
                warnings.append(f'CALL {pou}: 无引脚表，按 in0000.. 占位')
            return pins
        return []
    return resolver


# ---------------------------------------------------------------- 模型构建

def _stamp_vlines(model):
    """把网络级 vlinks 折回 wpyoga 的 cell.vlines 位图（bit0=向上，bit1=向下）。

    约定：vlinks[{col,row0,row1}] 表示 col 列右缘 row0..row1 的竖线；
    wpyoga 里该竖线记在 (row, col) cell 的「右侧竖线位图」上。
    若某 (row,col) 无 cell（理论上来回填补的 HLINE 已覆盖，防御性兜底），
    则补一个 VLINE cell 保持位图完整。
    """
    idx = {(c['row'], c['col']): c for c in model['cells']}
    for c in model['cells']:
        c['vlines'] = 0
    for v in model['vlinks']:
        for r in range(v['row0'], v['row1'] + 1):
            c = idx.get((r, v['col']))
            if c is None:
                c = {'row': r, 'col': v['col'], 'type': 'VLINE',
                     'code': ladparse.CELL['VLINE'], 'subtype': 'line',
                     'operand': '', 'vlines': 0}
                model['cells'].append(c)
                idx[(r, v['col'])] = c
            bits = 0
            if r > v['row0']:
                bits |= 1  # 向上
            if r < v['row1']:
                bits |= 2  # 向下
            c['vlines'] |= bits
    return model


def build_model(path, nets):
    warnings = []
    pou = {'type': 'main', 'index': 0,
           'name': os.path.splitext(os.path.basename(path))[0],
           'params': [], 'networks': []}
    resolver = make_pin_resolver(warnings)
    for i, net in enumerate(nets):
        model = ladparse.layout_network(net['instrs'], resolver)
        model['index'] = i
        model['net_no'] = net['net_no']
        model['title'] = net['title']
        model['stl'] = [f'{ins.mn} {", ".join(map(str, ins.ops))}'.strip()
                        for ins in net['instrs']]
        _stamp_vlines(model)
        if model['cols'] > 32 or model['rows'] > 32:
            warnings.append(f"网络{net['net_no']}: {model['cols']}列×{model['rows']}行 "
                            f"超出 wpyoga 32×32 限制")
        pou['networks'].append(model)
    return {'block': os.path.basename(path), 'source': 'stl',
            'pous': [pou], 'warnings': warnings}


# ---------------------------------------------------------------- CLI

def main():
    import argparse
    ap = argparse.ArgumentParser(description='STL → 梯形图 cell 模型(JSON) + SVG')
    ap.add_argument('stl')
    ap.add_argument('-o', '--svg', help='SVG 输出路径（默认 out/<名>.ladder.svg）')
    ap.add_argument('--json', help='JSON 模型输出路径（默认与 SVG 同名 .json）')
    args = ap.parse_args()

    text = open(args.stl, encoding='utf-8').read()
    nets = parse_stl(text)
    model = build_model(args.stl, nets)

    stem = os.path.splitext(os.path.basename(args.stl))[0]
    outdir = os.path.join(_HERE, '..', 'out')
    os.makedirs(outdir, exist_ok=True)
    svg_path = args.svg or os.path.join(outdir, f'{stem}.ladder.svg')
    json_path = args.json or os.path.splitext(svg_path)[0] + '.json'

    open(json_path, 'w', encoding='utf-8').write(
        json.dumps(model, ensure_ascii=False, indent=1))
    svg = ladrender.render(model)
    open(svg_path, 'w', encoding='utf-8').write(svg)

    pou = model['pous'][0]
    print(f"POU main 0 {pou['name']!r}: {len(pou['networks'])} 网络")
    for net in pou['networks']:
        ttl = f" · {net['title']}" if net['title'] else ''
        print(f"  网络{net['net_no']}: {net['cols']}列×{net['rows']}行 "
              f"{len(net['cells'])} cells{ttl}")
    for w in model['warnings']:
        print(f'  [警告] {w}', file=sys.stderr)
    print(f'写出 {json_path}')
    print(f'写出 {svg_path} ({len(svg)}B)')


if __name__ == '__main__':
    main()
