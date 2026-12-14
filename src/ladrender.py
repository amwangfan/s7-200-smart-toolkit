#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""ladrender.py — 把 ladparse.py 的网络模型渲染为梯形图 SVG（对标 Micro/WIN SMART）

纯 SVG、无外部资源；中文走系统字体回退。
用法：
  python3 ladrender.py <model.json> [-o out.svg]
  python3 ladrender.py <block.bin>  [-o out.svg]   # 直接吃块文件（自动调 ladparse）

可选高亮（功率流监控用，powerflow.py 传入）：render(model, hl=HL)
  HL = {
    'color': '#d42a1f',            # 高亮色（可省，默认 C_HL）
    'legend': '状态来源说明文字',   # 图注（可省）
    'nets': { (pou_i, net_i): {    # 键 = (POU 序号, 网络序号)
        'nodes': {(row, 列边界)},              # 导通（带电）节点
        'cells': {(row, col): (左通, 右通, 元素通)},  # 单元格三态
    }},
  }
  hl=None 时输出与旧版完全一致。
"""
from __future__ import annotations
import html
import json
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------- 几何参数
CW = 116          # 网格列宽(px)
RH = 46           # 网格行高(px)
RAIL_X = 46       # 左母线 x
HEAD_H = 34       # 网络标题栏高
NET_GAP = 14      # 网络间距
POU_HEAD_H = 40   # POU 标题栏高
MARGIN = 18       # 页边距
TOP = 18

C_WIRE = '#1a1a1a'
C_RAIL = '#333'
C_LABEL = '#111'
C_SUB = '#666'
C_BOX_LINE = '#1f4e99'
C_BOX_FILL = '#f2f7ff'
C_BOX_TITLE = '#123366'
C_HEAD_BG = '#eceff3'
C_HEAD_FG = '#222'
C_STL = '#999'
C_LIB_BG = '#f7f3e8'
C_HL = '#d42a1f'      # 能流高亮色（仅 render(hl=…) 时出现）
C_HL_W = 3            # 高亮线宽


def _wc(on, color=C_HL):
    """导通与否 → (颜色, 线宽)。"""
    return (color, C_HL_W) if on else (C_WIRE, 2)


def esc(s):
    return html.escape(str(s), quote=True)


class Svg:
    def __init__(self):
        self.parts = []

    def add(self, s):
        self.parts.append(s)

    def line(self, x1, y1, x2, y2, stroke=C_WIRE, w=2, dash=None):
        d = f' stroke-dasharray="{dash}"' if dash else ''
        self.add(f'<line x1="{x1:.1f}" y1="{y1:.1f}" x2="{x2:.1f}" y2="{y2:.1f}" '
                 f'stroke="{stroke}" stroke-width="{w}"{d}/>')

    def rect(self, x, y, w, h, fill='none', stroke=C_WIRE, sw=2, rx=0):
        self.add(f'<rect x="{x:.1f}" y="{y:.1f}" width="{w:.1f}" height="{h:.1f}" '
                 f'fill="{fill}" stroke="{stroke}" stroke-width="{sw}" rx="{rx}"/>')

    def text(self, x, y, s, size=11, fill=C_LABEL, anchor='middle', weight='normal', style=''):
        self.add(f'<text x="{x:.1f}" y="{y:.1f}" font-size="{size}" fill="{fill}" '
                 f'text-anchor="{anchor}" font-weight="{weight}" '
                 f'font-family="Microsoft YaHei, PingFang SC, Noto Sans CJK SC, sans-serif" {style}>{esc(s)}</text>')

    def circle(self, cx, cy, r, stroke=C_WIRE, w=2, fill='none'):
        self.add(f'<circle cx="{cx:.1f}" cy="{cy:.1f}" r="{r:.1f}" fill="{fill}" stroke="{stroke}" stroke-width="{w}"/>')


# ---------------------------------------------------------------- 单元格绘制

def draw_contact(svg, cx, cy, operand, nc=False, edge=None, notc=False,
                 hl=None, hl_color=C_HL):
    """触点：cy = 行中线。符号宽 30px。hl=(左通,右通,元素通) 或 None。"""
    x0, x1 = cx - 15, cx + 15
    l_on = r_on = e_on = False
    if hl:
        l_on, r_on, e_on = hl
    svg.line(cx - CW / 2, cy, x0, cy, *_wc(l_on, hl_color))
    svg.line(x1, cy, cx + CW / 2, cy, *_wc(r_on, hl_color))
    sc, sw = _wc(e_on, hl_color)
    if notc:
        svg.line(x0, cy - 12, x0, cy + 12, sc, sw)
        svg.line(x1, cy - 12, x1, cy + 12, sc, sw)
        svg.text(cx, cy + 4, 'NOT', size=10, weight='bold')
    else:
        svg.line(x0, cy - 12, x0, cy + 12, sc, sw)
        svg.line(x1, cy - 12, x1, cy + 12, sc, sw)
        if nc:
            svg.line(x0 - 4, cy + 12, x1 + 4, cy - 12, sc, sw)
        if edge:
            svg.text(cx, cy + 4, edge, size=11, weight='bold')
    if operand:
        svg.text(cx, cy - 18, operand, size=11)


def draw_cmp(svg, cx, cy, cell, hl=None, hl_color=C_HL):
    """比较触点：触点框 + 上行 op0、中行关系、下行 op1（对标 Micro/WIN 比较单元）。"""
    l_on = r_on = e_on = False
    if hl:
        l_on, r_on, e_on = hl
    x0, x1 = cx - 26, cx + 26
    svg.line(cx - CW / 2, cy, x0, cy, *_wc(l_on, hl_color))
    svg.line(x1, cy, cx + CW / 2, cy, *_wc(r_on, hl_color))
    sc, sw = _wc(e_on, hl_color)
    svg.line(x0, cy - 15, x0, cy + 15, sc, sw)
    svg.line(x1, cy - 15, x1, cy + 15, sc, sw)
    rel = cell.get('mn', '')[2:] or cell.get('mn', '')
    svg.text(cx, cy - 20, cell.get('op0', ''), size=10)
    svg.text(cx, cy + 4, rel, size=10, weight='bold')
    svg.text(cx, cy + 26, cell.get('op1', ''), size=10)


def draw_coil(svg, cx, cy, operand, kind='coil', n=None, hl=None, hl_color=C_HL):
    """线圈：hl=(左通,右通,元素通) 或 None。"""
    l_on = r_on = e_on = False
    if hl:
        l_on, r_on, e_on = hl
    svg.line(cx - CW / 2, cy, cx - 11, cy, *_wc(l_on, hl_color))
    svg.line(cx + 11, cy, cx + CW / 2, cy, *_wc(r_on, hl_color))
    sc, sw = _wc(e_on, hl_color)
    if kind == 'coil':
        svg.add(f'<path d="M {cx - 11:.1f} {cy - 12:.1f} A 12 12 0 0 0 {cx - 11:.1f} {cy + 12:.1f}" '
                f'fill="none" stroke="{sc}" stroke-width="{sw}"/>')
        svg.add(f'<path d="M {cx + 11:.1f} {cy - 12:.1f} A 12 12 0 0 1 {cx + 11:.1f} {cy + 12:.1f}" '
                f'fill="none" stroke="{sc}" stroke-width="{sw}"/>')
    else:  # set / reset：圆 + 字母
        svg.circle(cx, cy, 11, stroke=sc, w=sw)
        svg.text(cx, cy + 4, 'S' if kind == 'set' else 'R', size=11, weight='bold')
    svg.text(cx, cy - 18, operand, size=11)
    if n is not None:
        svg.text(cx, cy + 24, str(n), size=10, fill=C_SUB)


def draw_box(svg, cell, px, py, cw_px, hl=None, hl_color=C_HL):
    """盒：px,py = 左上角；cw_px = 每列像素宽。w/h 以网格列/行计。
    hl=(左通,右通,元素通) 或 None：元素通=EN 带电 → 边框/EN·ENO 引线高亮。"""
    l_on = r_on = e_on = False
    if hl:
        l_on, r_on, e_on = hl
    sc, sw = _wc(e_on, hl_color)
    box_line = sc if (hl and e_on) else C_BOX_LINE
    w = cell.get('w', 2)
    h = cell.get('h', 2)
    bw = w * cw_px
    bh = h * RH
    mn = cell['mn']
    title = cell.get('title') or mn
    svg.rect(px, py, bw, bh, fill=C_BOX_FILL, stroke=box_line, sw=sw, rx=3)
    # 标题
    svg.text(px + bw / 2, py + 16, title, size=12, weight='bold', fill=C_BOX_TITLE)
    if mn in ('TON', 'TONR', 'TOF', 'TP'):
        # 定时器号在盒上方右侧，PT 在左
        svg.text(px + bw - 8, py - 6, cell.get('t') or '', size=11, anchor='end', weight='bold')
        svg.line(px - 14, py + RH / 2, px, py + RH / 2, *_wc(l_on, hl_color))  # IN 引入
        svg.text(px + 8, py + RH / 2 + 4, 'IN', size=10, anchor='start', fill=C_BOX_TITLE)
        svg.text(px + 8, py + RH + RH / 2 + 4, 'PT', size=10, anchor='start', fill=C_BOX_TITLE)
        svg.text(px - 8, py + RH + RH / 2 + 4, cell.get('pt') or '', size=10, anchor='end')
        return
    # CALL / 其他盒：左排 EN+IN，右排 ENO+OUT
    pl = cell.get('pins_left', [])
    pr = cell.get('pins_right', [])
    for i, (nm, val) in enumerate(pl):
        yy = py + i * RH + RH / 2
        svg.line(px - 14 if i == 0 else px - 0, yy, px, yy,
                 *_wc(l_on if i == 0 else False, hl_color))  # EN 引入线稍长
        svg.text(px + 8, yy + 4, nm, size=10, anchor='start', fill=C_BOX_TITLE)
        if val:
            svg.text(px - 8, yy + 4, val, size=10, anchor='end')
    for i, (nm, val) in enumerate(pr):
        yy = py + i * RH + RH / 2
        svg.line(px + bw, yy, px + bw + 14 if i == 0 else px + bw, yy,
                 *_wc(r_on if i == 0 else False, hl_color))
        svg.text(px + bw - 8, yy + 4, nm, size=10, anchor='end', fill=C_BOX_TITLE)
        if val:
            svg.text(px + bw + 8, yy + 4, val, size=10, anchor='start')


# ---------------------------------------------------------------- 网络绘制

def render_network(svg, net, x_rail, y0, width_px, hl=None, hl_color=C_HL):
    """在 y0 处绘制一个网络，返回占用高度。
    hl=None → 普通渲染（与旧版逐字节一致）；
    hl={'nodes':{(row,边界)}, 'cells':{(row,col):(左通,右通,元素通)}} → 功率流高亮。
    """
    cols = net['cols']
    rows = net['rows']
    # 标题栏
    svg.rect(0, y0, width_px, HEAD_H, fill=C_HEAD_BG, stroke='none', sw=0)
    net_no = net.get('net_no', net['index'] + 1)  # stl2lad 保留 STL 原网络号
    head = f"网络 {net_no}"
    if net.get('title'):
        head += f"  {net['title']}"
    svg.text(MARGIN, y0 + 22, head, size=13, anchor='start',
             weight='bold', fill=C_HEAD_FG)
    stl = ' ; '.join(net.get('stl', []))
    maxch = max(10, int((width_px - 200) / 7.2))
    if len(stl) > maxch:
        stl = '…' + stl[-maxch:]
    svg.text(width_px - MARGIN, y0 + 22, stl, size=9, anchor='end', fill=C_STL)
    gy = y0 + HEAD_H + 10  # 网格顶

    def cyp(row):
        return gy + row * RH + RH / 2

    def cxp(col):
        return x_rail + col * CW + CW / 2

    # 水平线：把每行被占用的列连通（相邻 cell 间的边界由各自线段相接）
    hl_nodes = hl.get('nodes', set()) if hl else set()
    hl_cells = hl.get('cells', {}) if hl else {}

    def seg_on(row, k):
        """列 k 线段导通 = 该列元素的输出侧带电（RLO 流向观点）；
        无 cell 记录时退化为两端节点均带电。"""
        c = hl_cells.get((row, k))
        if c is not None:
            return bool(c[1])
        return (row, k) in hl_nodes and (row, k + 1) in hl_nodes

    rowmap = {}
    for c in net['cells']:
        rowmap.setdefault(c['row'], []).append(c)
    wired_rows = {}
    for row, cs in rowmap.items():
        cols_occ = set()
        for c in cs:
            for k in range(c['col'], c['col'] + c.get('w', 1)):
                cols_occ.add(k)
        runs = []
        for k in sorted(cols_occ):
            if runs and k == runs[-1][1] + 1:
                runs[-1][1] = k
            else:
                runs.append([k, k])
        wired_rows[row] = runs
        for a, b in runs:
            if hl is None:
                svg.line(x_rail + a * CW, cyp(row), x_rail + (b + 1) * CW, cyp(row))
            else:
                for k in range(a, b + 1):      # 高亮模式：按列边界分段着色
                    svg.line(x_rail + k * CW, cyp(row), x_rail + (k + 1) * CW,
                             cyp(row), *_wc(seg_on(row, k), hl_color))
    # 竖线（OR 合并线；纯导线 → 任一端带电即亮）
    for v in net['vlinks']:
        x = x_rail + (v['col'] + 1) * CW
        if hl is None:
            svg.line(x, cyp(v['row0']), x, cyp(v['row1']))
        else:
            bnd = v['col'] + 1
            for r in range(v['row0'], max(v['row1'], v['row0'] + 1)):
                on = (r, bnd) in hl_nodes or (r + 1, bnd) in hl_nodes
                svg.line(x, cyp(r), x, cyp(min(r + 1, v['row1'])),
                         *_wc(on, hl_color))
    # 左母线到首列的连接
    for row, runs in wired_rows.items():
        for a, b in runs:
            if a == 0:
                if hl is None:
                    svg.line(x_rail, cyp(row), x_rail + CW / 2, cyp(row))
                else:
                    svg.line(x_rail, cyp(row), x_rail + CW / 2, cyp(row),
                             *_wc((row, 0) in hl_nodes, hl_color))
    # cell 符号
    for c in net['cells']:
        t = c['type']
        chl = hl_cells.get((c['row'], c['col'])) if hl else None
        if t == 'HLINE':
            if hl is not None and chl:   # 高亮模式补画 HLINE 段（普通模式由行线覆盖）
                svg.line(x_rail + c['col'] * CW, cyp(c['row']),
                         x_rail + (c['col'] + 1) * CW, cyp(c['row']),
                         *_wc(chl[2], hl_color))
            continue
        cx = cxp(c['col'])
        cy = cyp(c['row'])
        if t == 'NO':
            draw_contact(svg, cx, cy, c['operand'], hl=chl, hl_color=hl_color)
        elif t == 'NC':
            draw_contact(svg, cx, cy, c['operand'], nc=True, hl=chl, hl_color=hl_color)
        elif t == 'EU':
            draw_contact(svg, cx, cy, c['operand'], edge='P', hl=chl, hl_color=hl_color)
        elif t == 'ED':
            draw_contact(svg, cx, cy, c['operand'], edge='N', hl=chl, hl_color=hl_color)
        elif t == 'NOT':
            draw_contact(svg, cx, cy, '', notc=True, hl=chl, hl_color=hl_color)
        elif t == 'CMP':
            draw_cmp(svg, cx, cy, c, hl=chl, hl_color=hl_color)
        elif t == 'COIL':
            draw_coil(svg, cx, cy, c['operand'], 'coil', hl=chl, hl_color=hl_color)
        elif t == 'SET':
            draw_coil(svg, cx, cy, c['operand'], 'set', c.get('n'), hl=chl, hl_color=hl_color)
        elif t == 'RESET':
            draw_coil(svg, cx, cy, c['operand'], 'reset', c.get('n'), hl=chl, hl_color=hl_color)
        elif t == 'BOX':
            draw_box(svg, c, x_rail + c['col'] * CW, gy + c['row'] * RH, CW,
                     hl=chl, hl_color=hl_color)
    # 母线
    svg.line(x_rail, gy - 6, x_rail, gy + rows * RH + 6, stroke=C_RAIL, w=3)
    return HEAD_H + 10 + rows * RH + 10 + NET_GAP


POU_KIND_ZH = {'main': '主程序', 'sbr': '子程序', 'int': '中断程序'}


def render(model, hl=None):
    """渲染整个块模型。hl=None → 与旧版逐字节一致；
    hl={'color'?, 'legend'?, 'nets':{(pou_i,net_i):{'nodes','cells'}}} → 功率流高亮。"""
    hl_nets = (hl or {}).get('nets', {})
    hl_color = (hl or {}).get('color', C_HL)
    legend = (hl or {}).get('legend')
    # 先量总尺寸
    maxcols = 0
    total_h = TOP + (18 if legend else 0)
    for pou in model['pous']:
        total_h += POU_HEAD_H + 8
        if pou.get('protected'):
            total_h += 34 + NET_GAP
            continue
        for net in pou['networks']:
            maxcols = max(maxcols, net['cols'])
            total_h += HEAD_H + 10 + net['rows'] * RH + 10 + NET_GAP
    width = RAIL_X + maxcols * CW + 150 + MARGIN
    width = max(width, 640)
    svg = Svg()
    svg.add(f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{total_h}" '
            f'viewBox="0 0 {width} {total_h}">')
    svg.add(f'<rect width="{width}" height="{total_h}" fill="white"/>')
    svg.text(MARGIN, TOP - 2 + 4, f"S7-200 SMART 梯形图 · {model['block']}",
             size=15, anchor='start', weight='bold')
    if legend:   # 功率流图注：独立一行（样例线 + 状态来源说明），不与标题争抢
        svg.line(MARGIN, TOP + 16, MARGIN + 26, TOP + 16, stroke=hl_color, w=C_HL_W)
        svg.text(MARGIN + 32, TOP + 20, legend, size=10, anchor='start', fill=C_SUB)
    y = TOP + 8 + (18 if legend else 0)
    for pou_i, pou in enumerate(model['pous']):
        kind_zh = POU_KIND_ZH.get(pou['type'], pou['type'])
        svg.rect(0, y, width, POU_HEAD_H, fill='#dde6f2', stroke='none', sw=0)
        label = f"{pou['name']}（{kind_zh} · {pou['type'].upper()}{pou['index']}）"
        svg.text(MARGIN, y + 25, label, size=14, anchor='start', weight='bold', fill='#123')
        y += POU_HEAD_H + 8
        if pou.get('protected'):
            rec = pou.get('library_record', {})
            svg.rect(MARGIN, y, width - 2 * MARGIN, 30, fill=C_LIB_BG, stroke='#c8b878', sw=1, rx=3)
            svg.text(MARGIN + 10, y + 20,
                     f"库指令 · 加密保护（fe 1e 44 记录 {rec.get('length', '?')}B，内部网络不显示）",
                     size=11, anchor='start', fill='#776611')
            y += 30 + NET_GAP
            continue
        if not pou['networks']:
            svg.text(MARGIN + 10, y + 16, '（空）', size=11, anchor='start', fill=C_SUB)
            y += 24 + NET_GAP
            continue
        for net in pou['networks']:
            y += render_network(svg, net, RAIL_X, y, width,
                                hl=hl_nets.get((pou_i, net['index'])) if hl else None,
                                hl_color=hl_color)
    svg.add('</svg>')
    return ''.join(svg.parts)


def main():
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument('input')
    ap.add_argument('-o', '--output')
    args = ap.parse_args()
    if args.input.endswith('.json'):
        model = json.load(open(args.input, encoding='utf-8'))
    else:
        import ladparse
        model = ladparse.parse_block(args.input)
    svg = render(model)
    out = args.output or args.input.rsplit('.', 1)[0] + '_ladder.svg'
    open(out, 'w', encoding='utf-8').write(svg)
    print(f'写出 {out} ({len(svg)}B)')


if __name__ == '__main__':
    main()
