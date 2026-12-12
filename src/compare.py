#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""compare.py — 在线比较：本地工程（块镜像 / STL 源） vs PLC 中的块

原理（依据 docs/checksum-analysis.md / docs/blob-codec.md / docs/ladder-format.md）：
  - 块头 [16:28] 是双 6B 时间戳（修改+创建），不是校验和 → 字节比较时掩掉；
  - 代码段内 fe 1e 44 记录载荷用「块头 CRC16」作种子加扰：时间戳变 → 种子变 →
    密文变。因此记录载荷一律先用各块自己的种子解出明文再比较；
  - 本地给 STL 时：s7asm 汇编并按 `// 网络N` 注释切分，与 PLC 取回块的 MAIN
    逐网络、逐条指令做语义 diff（助记符+归一化操作数），网络边界同步核对；
  - 本地给块镜像时：掩码字节比较（时间戳 + 记录密文豁免，记录比明文），
    sec2 元数据段若压缩字节不同但解压明文一致，只记提示不算差异。

用法：
  python3 compare.py prog.stl  --ip 192.168.1.10              # OB1 语义比较（在线）
  python3 compare.py ob1.bin   --ip 192.168.1.10              # OB1 字节比较（在线）
  python3 compare.py db1.bin   --ip 192.168.1.10 --block DB1  # DB1（在线）
  python3 compare.py local.bin --plc-file uploaded.bin        # 离线：两块文件对比
退出码：0=一致  1=不一致  2=错误（连接失败/文件无法解析等）
"""
from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
from dataclasses import dataclass, field

from blob_codec import iter_records, seed_from_header, decode, split_block, sec2_unpack  # noqa: E402
import s7asm  # noqa: E402
import ladparse  # noqa: E402

TS_RANGE = (16, 28)          # 块头双 6B 时间戳（修改 + 创建）
CODE_PREFIX = b"\xfe\x9c\x01\x4a\x82\x94\x07"
MEND = b"\xed"

BLOCK_TYPES = {"OB": 0x08, "DB": 0x0A, "SDB": 0x0B}
BLOCK_RE = re.compile(r"^(OB|DB|SDB)(\d+)$", re.I)


# ------------------------------------------------------------------ 结果模型

@dataclass
class Diff:
    """一处差异。offset=文件绝对偏移；network/instr 为语义比较定位。"""
    kind: str                       # header/code/sec2/record/network/instr/structure
    detail: str
    offset: int | None = None
    network: int | None = None      # 网络序号（0 起，MAIN 内）
    instr: int | None = None        # 网络内指令序号（0 起）

    def to_dict(self):
        return {k: v for k, v in vars(self).items() if v is not None}


@dataclass
class CompareResult:
    mode: str                       # 'bytes' | 'semantic'
    block: str
    equal: bool = True
    diffs: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def add(self, *a, **kw):
        self.equal = False
        self.diffs.append(Diff(*a, **kw))

    def note(self, s):
        self.notes.append(s)

    def to_dict(self):
        return {"mode": self.mode, "block": self.block, "equal": self.equal,
                "diffs": [d.to_dict() for d in self.diffs], "notes": self.notes}

    def report(self, name_a="本地", name_b="PLC"):
        lines = [f"[{self.block}] 比较模式={self.mode}  "
                 f"结果={'一致 ✓' if self.equal else f'不一致 ✗（{len(self.diffs)} 处）'}"]
        for d in self.diffs:
            loc = []
            if d.network is not None:
                loc.append(f"网络{d.network}")
            if d.instr is not None:
                loc.append(f"指令{d.instr}")
            if d.offset is not None:
                loc.append(f"偏移{d.offset:#x}")
            lines.append(f"  ✗ [{d.kind}] {' '.join(loc)} {d.detail}")
        for n in self.notes:
            lines.append(f"  · {n}")
        return "\n".join(lines)


# ------------------------------------------------------------------ 块取回

def fetch_block(ip, block="OB1", port=102):
    """在线从 PLC 取回块镜像（0x1D/0x1E/0x1F 上传协议，见 upload.py）。
    需要带 python-snap7 的运行环境。"""
    m = BLOCK_RE.match(block.strip().upper())
    if not m:
        raise ValueError(f"无法识别的块名 {block!r}（支持 OB1 / DB1 / SDB0 等）")
    btype, bnum = m.group(1).upper(), int(m.group(2))
    from s7conn import Smart200          # 延迟导入：离线比较不需要 snap7
    from upload import SmartUploader
    with Smart200(ip, port) as plc:
        return SmartUploader(plc).upload_block(btype, bnum)


# ------------------------------------------------------------------ 工具

def sniff_kind(path):
    """本地文件类型：'block'（pp 签名块镜像）或 'stl'（语句表源）。"""
    head = open(path, "rb").read(36)
    if head[:2] == b"pp" and len(head) >= 36 and head[5] in BLOCK_TYPES.values():
        return "block"
    return "stl"


_STRUCT_RES = [
    re.compile(r"^(ORGANIZATION_BLOCK|SUBROUTINE_BLOCK|INTERRUPT_BLOCK)\b", re.I),
    re.compile(r"^(TITLE|VERSION)\s*=", re.I),
    re.compile(r"^BEGIN$", re.I),
    re.compile(r"^END_\w+_BLOCK$", re.I),
    re.compile(r"^NETWORK\b", re.I),
]


def load_stl_lines(path):
    """读 STL 源：合并 \\ 续行；剔除 Micro/WIN 结构行（保留 `// 网络N` 注释）。"""
    text = open(path, encoding="utf-8").read().replace("\\\n", " ")
    out = []
    for raw in text.splitlines():
        s = raw.split("//")[0].split(";")[0].strip()
        if s and any(r.match(s) for r in _STRUCT_RES):
            continue
        out.append(raw)
    return out


def _masked_regions(block):
    """返回 (掩码区间列表, 记录列表[(off,len,plain)])。掩码=时间戳+记录密文。"""
    mask = [TS_RANGE]
    recs = []
    if len(block) >= 36 and block[:2] == b"pp":
        try:
            k0 = seed_from_header(block[:36])
            for off, ln, payload in iter_records(block, 36, len(block)):
                mask.append((off + 9, off + 9 + ln))
                recs.append((off, ln, decode(payload, k0)))
        except Exception:
            pass
    return mask, recs


def _try_zlib(region):
    """在段首 16B 内找 zlib 魔数并解压；失败返回 None（DB1 的 zlib 在段内偏移3）。"""
    for i in range(min(16, len(region) - 1)):
        if region[i:i + 2] in (b"\x78\x9c", b"\x78\xda", b"\x78\x01"):
            import zlib
            try:
                return zlib.decompress(region[i:])
            except Exception:
                return None
    return None


def _region_name(off, code_len):
    if off < 36:
        return "header"
    if off < 36 + code_len:
        return "code"
    return "sec2"


# ------------------------------------------------------------------ 字节比较（掩码）

def compare_block_bytes(b_local, b_plc, block_name="OB1"):
    """掩码字节比较。豁免区：块头[16:28] 时间戳、fe 1e 44 记录密文（比明文）。"""
    res = CompareResult(mode="bytes", block=block_name)
    for tag, b in (("本地", b_local), ("PLC", b_plc)):
        if len(b) < 36 or b[:2] != b"pp":
            res.add("structure", f"{tag}侧不是 pp 块镜像（长度 {len(b)}B）")
            return res

    hl, cl, sl = split_block(b_local)
    hp, cp, sp = split_block(b_plc)
    res.note(f"块头字段：本地 类型{hl[5]:#04x}/块号{struct.unpack('>H', hl[6:8])[0]}"
             f"/总长{len(b_local)}B ；PLC 类型{hp[5]:#04x}/块号{struct.unpack('>H', hp[6:8])[0]}"
             f"/总长{len(b_plc)}B（时间戳 [16:28] 已掩去）")
    if hl[5] != hp[5] or hl[6:8] != hp[6:8]:
        res.add("header", "块类型/块号不一致", offset=5)
    if len(b_local) != len(b_plc):
        res.add("structure", f"块长度不同：本地 {len(b_local)}B vs PLC {len(b_plc)}B")

    mask_l, recs_l = _masked_regions(b_local)
    mask_p, recs_p = _masked_regions(b_plc)
    mask = mask_l + mask_p

    def masked(off):
        return any(a <= off < b for a, b in mask)

    # 逐字节扫描（掩码区豁免），差异合并为连续区间
    n = min(len(b_local), len(b_plc))
    run_start = None
    for i in range(n + 1):
        differ = i < n and not masked(i) and b_local[i] != b_plc[i]
        if differ and run_start is None:
            run_start = i
        elif not differ and run_start is not None:
            _report_byte_run(res, run_start, i, b_local, b_plc, len(cl))
            run_start = None
    if len(b_local) != len(b_plc):
        res.add("structure", f"长度差：对齐部分之外的尾部 {abs(len(b_local) - len(b_plc))}B",
                offset=n)

    # 记录明文逐一比较（豁免密文后的内容级核对）
    if len(recs_l) != len(recs_p):
        res.add("record", f"fe 1e 44 记录数不同：本地 {len(recs_l)} vs PLC {len(recs_p)}")
    for i, ((ol, ll, pl), (op, lp, pp)) in enumerate(zip(recs_l, recs_p)):
        if ll != lp:
            res.add("record", f"记录{i} 长度不同：{ll}B vs {lp}B", offset=op)
        elif pl != pp:
            at = next(j for j in range(ll) if pl[j] != pp[j])
            res.add("record", f"记录{i} 明文不同（记录内偏移 {at:#x}）："
                    f"本地 {pl[at]:02x} vs PLC {pp[at]:02x}", offset=op + 9 + at)

    # sec2 软比较：压缩字节不同但解压明文一致 → 撤回 sec2 差异，降级为提示
    if sl != sp:
        pl, pp = _try_zlib(sl), _try_zlib(sp)
        if pl is not None and pp is not None and pl == pp:
            n0 = len(res.diffs)
            res.diffs = [d for d in res.diffs if d.kind != "sec2-zlib"]
            if len(res.diffs) != n0:
                res.note("sec2 压缩字节不同但解压明文一致（zlib 压缩参数差异），不计为差异")
                res.equal = not res.diffs
    return res


def _report_byte_run(res, a, b, b_local, b_plc, code_len):
    kind = _region_name(a, code_len)
    # sec2 整段差异先按 sec2-zlib 记录，给软比较一次撤回机会
    if kind == "sec2":
        kind = "sec2-zlib"
    res.add(kind, f"本地 {b_local[a]:02x}… vs PLC {b_plc[a]:02x}…（连续 {b - a}B）", offset=a)


# ------------------------------------------------------------------ 语义比较（STL vs 块）

def split_main_networks(block):
    """块镜像 → MAIN 各网络 [(chunk_bytes, 文件绝对偏移)]。
    网络边界取自 sec2 词数组（ladparse 实证：词数组=代码段逐块长度表）。"""
    _, code, sec2 = split_block(block)
    _, plain, _ = sec2_unpack(sec2)
    words = []
    s = 0
    while s < len(code):
        w = struct.unpack("<H", plain[2 * len(words):2 * len(words) + 2])[0]
        words.append(w)
        s += w
    nets = []
    off = 0
    for i, w in enumerate(words):
        chunk = code[off:off + w]
        if chunk == MEND:                       # MAIN 结束
            break
        if chunk[:2] == b"\xfe\x9c":            # 首块：7B 代码段头 + 网络0
            nets.append((chunk[7:], 36 + off + 7))
        elif chunk[:1] in (b"\xd6", b"\xcd"):   # 防御：SBR/INT 标记（MAIN 无 MEND 时）
            break
        else:
            nets.append((chunk, 36 + off))
        off += w
    return nets


def _decode_net(chunk):
    """网络字节块 → 归一化指令列表 [(mn, ops…)]。解码失败返回 None。"""
    try:
        return [(i.mn, tuple(str(o) for o in i.ops))
                for i in ladparse.decode_network(chunk)]
    except Exception:
        return None


def compare_stl_semantic(stl_lines, plc_block, block_name="OB1"):
    """本地 STL（MAIN） vs PLC 块 MAIN：逐网络逐指令语义 diff。"""
    res = CompareResult(mode="semantic", block=block_name)
    stream, net_sizes, net_titles = s7asm.assemble_with_bounds(stl_lines)
    local_chunks = []
    s = 0
    for w in net_sizes:
        local_chunks.append(stream[s:s + w])
        s += w
    try:
        plc_nets = split_main_networks(plc_block)
    except Exception as e:
        res.add("structure", f"PLC 块网络边界解析失败：{e}")
        return res
    plc_chunks = [c for c, _ in plc_nets]
    plc_offsets = [o for _, o in plc_nets]
    res.note(f"网络数：本地 {len(local_chunks)} vs PLC {len(plc_chunks)}"
             f"（比较范围=MAIN；SBR/INT 不在 STL 语义比较范围内）")

    if len(local_chunks) != len(plc_chunks):
        res.add("network", f"网络数不同：本地 {len(local_chunks)} vs PLC {len(plc_chunks)}")
    for i, (lc, pc) in enumerate(zip(local_chunks, plc_chunks)):
        title = f"（{net_titles[i]}）" if i < len(net_titles) and net_titles[i] else ""
        if lc == pc:
            continue
        li, pi = _decode_net(lc), _decode_net(pc)
        if li is None or pi is None:
            at = next((j for j in range(min(len(lc), len(pc))) if lc[j] != pc[j]),
                      min(len(lc), len(pc)))
            res.add("network", f"网络{i}{title} 字节不同且指令解码失败"
                    f"（本地 {len(lc)}B vs PLC {len(pc)}B）",
                    offset=plc_offsets[i] + at, network=i)
            continue
        if len(li) != len(pi):
            res.add("network", f"网络{i}{title} 指令数不同：本地 {len(li)} vs PLC {len(pi)}",
                    network=i)
        for j, (a, b) in enumerate(zip(li, pi)):
            if a != b:
                res.add("instr",
                        f"本地 {a[0]} {' '.join(a[1])} ≠ PLC {b[0]} {' '.join(b[1])}",
                        network=i, instr=j)
    return res


# ------------------------------------------------------------------ CLI

def main(argv=None):
    ap = argparse.ArgumentParser(
        description="在线比较：本地工程（块镜像/STL） vs PLC 中的块")
    ap.add_argument("local", help="本地文件：块镜像（pp 签名）或 STL 源")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--ip", help="PLC IP（在线取回比较，如 192.168.1.10）")
    g.add_argument("--plc-file", help="已取回的 PLC 块镜像文件（离线比较）")
    ap.add_argument("--block", default="OB1",
                    help="比较哪个块：OB1（默认）/ DB1 / SDB0")
    ap.add_argument("--port", type=int, default=102)
    ap.add_argument("--json", action="store_true", help="机器可读 JSON 输出")
    args = ap.parse_args(argv)

    try:
        kind = sniff_kind(args.local)
        if args.plc_file:
            plc_block = open(args.plc_file, "rb").read()
            src = args.plc_file
        else:
            plc_block = fetch_block(args.ip, args.block, args.port)
            src = f"{args.ip}"
    except Exception as e:
        print(f"[错误] 取回/读取失败：{e}", file=sys.stderr)
        return 2

    try:
        if kind == "stl":
            if not args.block.upper().startswith("OB"):
                print("[错误] STL 语义比较仅适用于 OB（MAIN 程序）", file=sys.stderr)
                return 2
            res = compare_stl_semantic(load_stl_lines(args.local), plc_block,
                                       args.block.upper())
        else:
            res = compare_block_bytes(open(args.local, "rb").read(), plc_block,
                                      args.block.upper())
    except Exception as e:
        print(f"[错误] 比较失败：{e}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(res.to_dict(), ensure_ascii=False, indent=1))
    else:
        print(f"本地={args.local}（{'STL 源' if kind == 'stl' else '块镜像'}）  "
              f"PLC侧={src}（{args.block.upper()}）")
        print(res.report())
    return 0 if res.equal else 1


if __name__ == "__main__":
    sys.exit(main())
