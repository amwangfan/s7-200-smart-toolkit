#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""powerflow.py — S7-200 SMART 梯形图功率流（能流）监控渲染（离线快照版）

对标 Micro/WIN SMART「程序状态监控」：梯形图上导通的触点/线圈/连线以高亮色描边。

求值模型（依据 ladparse 的网格模型：cells[{row,col,type,w}] + vlinks[{col,row0,row1}]）：
  - 节点 = (行, 列边界)；左母线对所有起于第 0 列的行供电（恒带电）；
  - 按列边界从左到右推进：先合并该边界处的竖线（OR 汇合，纯导线），
    再求该列全部元素的输出 —— 布局保证无回路，一遍收敛；
  - 元素语义：
      NO(0x14)  导通 = 状态==1          NC(0x15)  导通 = 状态==0
      EU/ED     直通（静态快照无法求值"沿"，标注为假设）
      NOT       输出 = NOT 输入（RLO 取反）
      COIL/SET/RESET  输出 = 输入（线圈带电=输入导通）
      BOX       输出 = 输入（EN→ENO 直通；执行错误导致的 ENO 断开无法离线判定）
      HLINE     纯导线，恒通
      未识别元素  直通并标注
  - SM 特殊点（真实语义）：SM0.0 恒 1；SM0.1 仅首扫描周期为 1（--first-scan）。

接口（供将来接网关实时刷新）：
  evaluate_network(net, state, first_scan=False) -> dict
  evaluate_model(model, state, first_scan=False) -> {(pou_i, net_i): result}
  render_powerflow(model, results, source_note) -> svg 文本

用法：
  python3 powerflow.py ob1.bin --state state.json -o out.svg
  python3 powerflow.py ob1.bin --demo -o out.svg          # 内置演示状态
state.json：{"I0.0":1, "Q0.1":0, "VB100":85, ...}（位地址取值 0/1；
  也兼容网关帧风格 {"i":{"I0.0":true},"q":{...}} 的嵌套形式）
"""
from __future__ import annotations

import argparse
import json
import os
import sys

import ladparse  # noqa: E402
import ladrender  # noqa: E402

# SM 特殊标志（真实语义）
SM_ALWAYS_ON = "SM0.0"      # 恒 1
SM_FIRST_SCAN = "SM0.1"     # 首扫描周期为 1

BIT_RE_PARTS = ("I", "Q", "M", "V", "SM", "S", "L", "T", "C", "HC")


# ------------------------------------------------------------------ 状态字典

def norm_operand(op):
    """操作数归一化：'i0.0' → 'I0.0'、' sm0.0 ' → 'SM0.0'。"""
    return str(op).strip().upper()


def flatten_state(raw):
    """接受扁平 {"I0.0":1} 或网关风格 {"i":{"I0.0":true},"q":{...}} 嵌套字典。"""
    out = {}
    for k, v in raw.items():
        if isinstance(v, dict):
            for k2, v2 in v.items():
                out[norm_operand(k2)] = v2
        else:
            out[norm_operand(k)] = v
    return out


def state_bit(state, operand, first_scan=False):
    """取位状态（0/1）。SM0.0/SM0.1 按真实语义覆盖字典；未知位默认 0。"""
    op = norm_operand(operand)
    if op == SM_ALWAYS_ON:
        return 1
    if op == SM_FIRST_SCAN:
        return 1 if first_scan else 0
    v = state.get(op, 0)
    if isinstance(v, str):
        v = v.strip().lower()
        return 0 if v in ("0", "false", "off", "") else 1
    return 1 if v else 0


# ------------------------------------------------------------------ 能流求值

def transfer(cell, power_in, state, first_scan):
    """单元素传递函数 → (power_out, conduct, note|None)。
    conduct = 元素自身闭合（触点条件成立）；power_out = 右侧节点带电。"""
    t = cell["type"]
    if t == "HLINE":
        return power_in, True, None
    if t == "NO":
        v = state_bit(state, cell.get("operand", ""), first_scan)
        return power_in and v == 1, v == 1, None
    if t == "NC":
        v = state_bit(state, cell.get("operand", ""), first_scan)
        return power_in and v == 0, v == 0, None
    if t in ("EU", "ED"):
        return power_in, True, "沿检测按直通处理（静态快照无法求值沿）"
    if t == "CMP":
        return power_in, True, "比较触点按直通处理（静态快照无法求值比较）"
    if t == "NOT":
        return (not power_in), True, None
    if t in ("COIL", "SET", "RESET"):
        return power_in, True, None
    if t == "BOX":
        return power_in, True, None     # EN→ENO 直通
    return power_in, True, f"未识别元素 {t}，按直通处理"


def evaluate_network(net, state, first_scan=False):
    """求一个网络的能流状态。

    net: ladparse 网络模型 {cells, vlinks, cols, rows}
    state: 归一化前的变量状态字典（{"I0.0":1,...}；嵌套形式请先 flatten_state）

    返回 {
      'powered': bool,                 # 网络内任一输出（线圈/盒）带电
      'nodes':   {(row,边界): bool},   # 全部节点带电状态
      'cells':   {(row,col): {'in','out','conduct','operand','type','note'}},
      'outputs': {操作数或盒: 带电},    # 线圈/盒输出的带电状态
      'assumptions': [str],            # 直通假设等说明
    }
    """
    state = {norm_operand(k): v for k, v in state.items()}
    cells = net.get("cells", [])
    vlinks = net.get("vlinks", [])
    maxb = max([c["col"] + c.get("w", 1) for c in cells], default=0)

    nodes = {}
    cellres = {}
    assumptions = []

    def getn(r, b):
        return nodes.get((r, b), False)

    def setn(r, b, val):
        if val:
            nodes[(r, b)] = True

    # 左母线：凡第 0 列有元素的行，其 0 边界恒带电
    for c in cells:
        if c["col"] == 0:
            nodes[(c["row"], 0)] = True

    cells_by_col = {}
    for c in cells:
        cells_by_col.setdefault(c["col"], []).append(c)

    for b in range(0, maxb + 1):
        # 1) 竖线汇合（纯导线：OR 合并该边界 row0..row1 的节点）
        for v in vlinks:
            if v["col"] + 1 != b:
                continue
            if any(getn(r, b) for r in range(v["row0"], v["row1"] + 1)):
                for r in range(v["row0"], v["row1"] + 1):
                    setn(r, b, True)
        # 2) 该列元素求值（布局保证能流单向向右，左边界状态已最终确定）
        for c in cells_by_col.get(b, []):
            r, w = c["row"], c.get("w", 1)
            pin = getn(r, b)
            pout, conduct, note = transfer(c, pin, state, first_scan)
            setn(r, b + w, pout)
            if note and note not in assumptions:
                assumptions.append(note)
            cellres[(r, c["col"])] = {
                "in": pin, "out": pout, "conduct": conduct,
                "type": c["type"], "operand": c.get("operand") or c.get("mn") or "",
                "note": note, "w": w,
            }

    outputs = {}
    for (r, col), cr in cellres.items():
        if cr["type"] in ("COIL", "SET", "RESET", "BOX"):
            outputs[cr["operand"]] = cr["in"]
    return {
        "powered": any(cr["in"] for cr in cellres.values()
                       if cr["type"] in ("COIL", "SET", "RESET", "BOX")),
        "nodes": nodes,
        "cells": cellres,
        "outputs": outputs,
        "assumptions": assumptions,
    }


def evaluate_model(model, state, first_scan=False):
    """整块求值 → {(pou_i, net_index): evaluate_network 结果}。库加密 POU 跳过。"""
    results = {}
    for pou_i, pou in enumerate(model.get("pous", [])):
        if pou.get("protected"):
            continue
        for net in pou.get("networks", []):
            results[(pou_i, net["index"])] = evaluate_network(net, state, first_scan)
    return results


# ------------------------------------------------------------------ 渲染

def render_powerflow(model, results, source_note=""):
    """求值结果 → 高亮 SVG（复用 ladrender，单可选参数 hl）。
    单元格三态（左通,右通,元素通）：触点元素通=输入带电且条件成立；
    NOT/线圈/盒元素通=输入带电（NOT 右通=取反后的输出）。"""
    nets_hl = {}
    for key, res in results.items():
        nodes_on = {nb for nb, v in res["nodes"].items() if v}
        cells_hl = {}
        for (r, col), cr in res["cells"].items():
            # 左/右引脚 = 该元素自身的入/出（RLO 流向观点：OR 汇合点不向
            # 非导通支路反向"点亮"）；元素本体：触点=输入带电且条件成立
            elem_on = cr["in"] and cr["conduct"] if cr["type"] in ("NO", "NC") \
                else cr["in"]
            cells_hl[(r, col)] = (cr["in"], cr["out"], elem_on)
        nets_hl[key] = {"nodes": nodes_on, "cells": cells_hl}
    legend = "功率流监控（离线快照）：红色=导通"
    if source_note:
        legend += f" · 状态来源：{source_note}"
    legend += " · SM0.0 恒 1"
    return ladrender.render(model, hl={"nets": nets_hl, "legend": legend})


# ------------------------------------------------------------------ 演示状态

def demo_state(model):
    """内置演示状态：块内出现的全部触点操作数置 1（NC 因而断开、NO 导通，
    两种形态都能看到）。SM 特殊点不写进字典，由求值器按真实语义处理。"""
    st = {}
    for pou in model.get("pous", []):
        if pou.get("protected"):
            continue
        for net in pou.get("networks", []):
            for c in net.get("cells", []):
                op = c.get("operand")
                if c["type"] in ("NO", "NC") and op:
                    st[norm_operand(op)] = 1
    return st


# ------------------------------------------------------------------ CLI

def main(argv=None):
    ap = argparse.ArgumentParser(description="梯形图功率流监控渲染（离线快照）")
    ap.add_argument("block", help="块镜像文件（如 OB1.bin）")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--state", help="变量状态 JSON 文件（位地址→0/1 字典）")
    g.add_argument("--demo", action="store_true", help="内置演示状态（全部触点置 1）")
    ap.add_argument("--first-scan", action="store_true",
                    help="按首扫描周期求值（SM0.1=1；缺省 SM0.1=0）")
    ap.add_argument("-o", "--output", help="输出 SVG（缺省 <块名>_powerflow.svg）")
    ap.add_argument("--summary", action="store_true", help="打印逐网络导通摘要")
    args = ap.parse_args(argv)

    model = ladparse.parse_block(args.block)
    if args.state:
        raw = json.load(open(args.state, encoding="utf-8"))
        state = flatten_state(raw)
        source = os.path.basename(args.state)
    else:
        state = demo_state(model)
        source = "内置演示（全触点置 1）"
    if args.first_scan:
        source += " · 首扫描周期"

    results = evaluate_model(model, state, first_scan=args.first_scan)
    svg = render_powerflow(model, results, source)
    out = args.output or os.path.splitext(args.block)[0] + "_powerflow.svg"
    open(out, "w", encoding="utf-8").write(svg)
    print(f"写出 {out} ({len(svg)}B)")

    if args.summary:
        for pou_i, pou in enumerate(model["pous"]):
            if pou.get("protected"):
                continue
            for net in pou["networks"]:
                res = results[(pou_i, net["index"])]
                mark = "●" if res["powered"] else "○"
                outs = " ".join(f"{k}={'1' if v else '0'}"
                                for k, v in res["outputs"].items())
                print(f"  {mark} {pou['name']} 网络{net['index'] + 1}: {outs}")
                for a in res["assumptions"]:
                    print(f"      （假设）{a}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
