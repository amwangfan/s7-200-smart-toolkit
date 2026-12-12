#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""smart_parse.py — Micro/WIN SMART .smart / .smartlib 工程文件解析器

格式依据（社区逆向文档，tools/s7-200-smart-project-file/doc/，下称 wpyoga 文档）：
  * 外层：4B 魔数(DEM\\0=R01, SH3\\0=R02, GJK\\0=老S7-200) + 12B 版本串 + 26B
    （库文件含 16B GUID）+ 2B 盐 + 密码散列（R01=20B SHA-1 位, R02=64B SHA-512 位）
    + 4B LE 未压缩大小 + zlib 单流。
  * 流内：流头 → 打印机信息 → 时间戳组1 → 系统块 → 时间戳组2 → 程序块(POU/网络/单元格)
    → 符号表 → 状态表 → 数据块 → 00 → CPU 信息 → 0000 → 尾部各配置段。

本解析器对 template.smart（R01，DEM）做到单元格级完整走查；
对 uss_protocol.smartlib（R02，SH3，库 POU 受保护）做到节目录级（受保护体按不透明块标注）。

用法：
  python3 smart_parse.py <file.smart|file.smartlib> [--cells] [--dump-hex off len]
"""
from __future__ import annotations
import argparse
import struct
import sys
import zlib

# ---------------------------------------------------------------- 基础读取器

class R:
    """流式小端读取器，带偏移记录，用于节区边界核验。"""
    def __init__(self, buf: bytes, pos: int = 0):
        self.b = buf
        self.p = pos

    def u8(self):
        v = self.b[self.p]; self.p += 1; return v

    def u16(self):
        v = struct.unpack_from('<H', self.b, self.p)[0]; self.p += 2; return v

    def u32(self):
        v = struct.unpack_from('<I', self.b, self.p)[0]; self.p += 4; return v

    def take(self, n: int) -> bytes:
        v = self.b[self.p:self.p + n]; self.p += n; return v

    def str16(self) -> bytes:
        n = self.u16()
        return self.take(n)

    def expect(self, bs: bytes, what: str):
        got = self.take(len(bs))
        if got != bs:
            raise ValueError(f'@{self.p - len(bs)} {what}: 期望 {bs.hex(" ")} 实得 {got.hex(" ")}')

    def expect0(self, n: int, what: str):
        got = self.take(n)
        if any(got):
            raise ValueError(f'@{self.p - n} {what}: 期望全 0 实得 {got.hex(" ")}')


def gbk(b: bytes) -> str:
    return b.decode('gb2312', errors='replace')


def ts16(b: bytes) -> str:
    """16B 时间戳：8×u16LE = 年 月 周 日 时 分 秒 毫秒"""
    if len(b) < 16:
        return b.hex()
    y, mo, dow, d, h, mi, s, ms = struct.unpack('<8H', b[:16])
    if y == 0:
        return '(zero)'
    return f'{y:04d}-{mo:02d}-{d:02d} {h:02d}:{mi:02d}:{s:02d}.{ms:03d} w{dow}'


# ---------------------------------------------------------------- 单元格

CELL_TYPE = {
    0x0000: 'arrow/vline', 0x0001: 'hline', 0x0014: 'NO contact', 0x0015: 'NC contact',
    0x0018: 'NOT', 0x0019: 'EU(P)', 0x001a: 'ED(N)', 0x001b: 'coil', 0x001d: 'set coil',
    0x0020: 'reset coil', 0x0023: 'NOP box', 0x014a: 'ADD_R box', 0x0149: 'LPF box',
    0x0159: 'ADD_I box', 0x00a0: 'XMT box', 0x01a0: 'MOV_W box',
    0x01f4: 'TON box', 0x01f6: 'TOF box',
    0x03e8: 'MAIN', 0x03e9: 'subroutine', 0x03ea: 'interrupt', 0x03eb: 'FB',
}
CELL_SUBTYPE = {0: 'vline', 1: 'box-top', 2: 'box-part', 3: 'contact', 4: 'coil',
                5: 'hline', 6: 'dangling-arrow', 7: 'final-arrow'}


class Cell:
    """wpyoga 'Program Block.md' 单元格（R01 实测布局，逐字节经 template.smart 验证）：

      hdr12  = 00, row, col, 03 01, type u16, unk u8, subtype u8, vlines u8, unk2 u16
      numrec = u16（通常 3；其后 3 条记录，每条 = 2 个 26B 子记录，记录间 1B 00 分隔）
      子记录 = 24B 数据 + 2B 状态（01 00=空 / 02 02=有值；rec2u0 状态偶见 00 01）
      tail   = 01 01 + u16 取值记录数 + 取值记录…
      取值记录 = u16 索引 + u16 类型(02 03 符号串 / 01 03 地址 / 00 03 数值)
                + 3×(01 + 3B) 标志组 + 类型载荷
    """
    def __init__(self):
        self.row = self.col = 0
        self.type = 0
        self.subtype = 0
        self.vlines = 0
        self.records = []      # 6 个子记录 (data24, status2)
        self.values = []       # 取值记录原始字节列表

    def parse(self, r: R):
        z, self.row, self.col = r.u8(), r.u8(), r.u8()
        r.expect(b'\x03\x01', 'cell marker 03 01')
        self.type = r.u16()
        self.unk0 = r.u8()
        self.subtype = r.u8()
        self.vlines = r.u8()
        self.unk2 = r.u16()
        nrec = r.u16()
        for i in range(nrec * 2):
            data24 = r.take(24)
            status = r.take(2)
            self.records.append((data24, status))
            if i % 2 == 1 and i != nrec * 2 - 1:
                r.expect0(1, 'cell record separator')
        r.expect(b'\x01\x01', 'cell tail 01 01')
        nval = r.u16()
        for _ in range(nval):
            self.values.append(self._parse_value(r))
        return self

    def _parse_value(self, r: R):
        """取值记录（wpyoga 文档示例：Always_On / VW15 / VD16 / &VB123 / 常数）。
        盒参数数组里还混有裸 2B 索引标记（FF FF=EN/ENO 横线，或空引脚序号）。"""
        start = r.p
        idx = r.u16()
        vt_peek = struct.unpack_from('<H', r.b, r.p)[0]
        if vt_peek not in (0x0300, 0x0301, 0x0302):
            return {'idx': idx, 'type': None, 'groups': [], 'payload': b'',
                    'raw': r.b[start:r.p]}          # 裸索引标记
        vt = r.u16()
        g = []
        for _ in range(3):
            f = r.u8()
            g.append((f, r.take(3)))
        payload = b''
        if vt == 0x0302:      # 符号/字符串：2B(01 00) + 1B 长度 + 内容
            t2 = r.u16()
            n = r.u8()
            payload = struct.pack('<H', t2) + bytes([n]) + r.take(n)
        elif vt == 0x0301:    # 地址：01 + 3B(00 ss 10) + 2B + 1B + 4B 偏移
            b = r.u8()
            typ3 = r.take(3)
            w2 = r.u16()
            z = r.u8()
            off = r.u32()
            payload = bytes([b]) + typ3 + struct.pack('<H', w2) + bytes([z]) + struct.pack('<I', off)
        elif vt == 0x0300:    # 数值：3B 类型 + 4B 值 + 1B 00
            typ3 = r.take(3)
            val = r.u32()
            z = r.u8()
            payload = typ3 + struct.pack('<I', val) + bytes([z])
        else:                 # 未知类型：保守读 0 字节，调用方自查
            pass
        raw = r.b[start:r.p]
        return {'idx': idx, 'type': vt, 'groups': g, 'payload': payload, 'raw': raw}

    def label(self) -> str:
        """rec1.u0 的 24B 数据区首字符 = 触点/线圈标签（' ', '/', 'R', 'S', 'P', 'N', 'NOT'…）"""
        if len(self.records) >= 3:
            d = self.records[2][0].rstrip(b'\x00')
            if d:
                return gbk(d)
        return ''

    def desc(self) -> str:
        t = CELL_TYPE.get(self.type, f'type={self.type:#x}')
        st = CELL_SUBTYPE.get(self.subtype, f'sub={self.subtype}')
        lab = self.label()
        vals = []
        for v in self.values:
            if v['type'] == 0x0302 and len(v['payload']) >= 3:
                n = v['payload'][2]
                vals.append(gbk(v['payload'][3:3 + n]))
            elif v['type'] == 0x0301 and len(v['payload']) == 12:
                vals.append(f"addr sz={v['payload'][2]} off={struct.unpack('<I', v['payload'][8:12])[0]}")
            elif v['type'] == 0x0300 and len(v['payload']) == 8:
                vals.append(f"num={struct.unpack('<i', v['payload'][3:7])[0]}")
        s = f'({self.row},{self.col}) {t}/{st}'
        if self.vlines:
            s += f' vlines={self.vlines}'
        if lab:
            s += f' label={lab!r}'
        if vals:
            s += f' vals={vals}'
        return s


# ---------------------------------------------------------------- 网络 / POU

class Network:
    def __init__(self):
        self.index = 0
        self.title = b''
        self.comment = b''
        self.cells: list[Cell] = []

    def parse(self, r: R, ver: str):
        self.index = r.u16()
        r.expect(b'\x02\x01', 'network marker')
        nv = r.u16()                       # 04 00: R01/R02; 07 00: R03
        self.net_ver = nv
        self.title = r.str16()
        r.expect0(1, 'after network title')
        self.comment = r.str16()
        v1 = r.u8()                        # 01: R01/R02; 02: R03
        b0 = r.u8()                        # 00: R01/R02; 02: R03
        if ver == 'R03':
            r.expect0(4, 'R03 network field')
        r.expect0(4, 'network reserved')
        r.expect(b'\x02', 'network 02')
        self.bookmark = r.u32()
        r.expect0(4, 'network reserved2')
        r.expect(b'\x01', 'network 01')
        ncell = r.u16()
        for _ in range(ncell):
            self.cells.append(Cell().parse(r))
        return self

    def desc(self) -> str:
        t = gbk(self.title)
        return f'网络{self.index}: {len(self.cells)} 单元格' + (f' 标题={t!r}' if t else '')


class POU:
    def __init__(self):
        self.networks: list[Network] = []

    def parse(self, r: R, ver: str):
        self.fmt = r.u8()                  # 07: R01; 08: R02
        self.type = r.u16()                # 03e8 MAIN / 03e9 SBR / 03ea INT
        r.expect0(2, 'POU null2')
        self.index = r.u16()
        self.flag4 = r.u32()               # 项目=01 00 00 00；库 POU=00 02 00 00 / 02 00 00 00
        self.guid = r.take(16)             # 项目全 0；库 POU = 库 GUID
        if ver != 'R01':
            self.open_status = r.u32()     # R02+ 编辑器打开状态
        self.pou_ver = r.u16()             # 0B 00: R01; 0D 00: R02
        self.name = r.str16()
        r.expect0(1, 'after POU name')
        self.comment = b''
        if ver == 'R01':
            self.comment = r.str16()       # 仅 R01 有 POU 注释
            r.expect0(1, 'after POU comment')
        self.author = r.str16()
        if ver == 'R01':
            self.protection = r.take(25)   # R01: 25B
        else:
            self.protection = r.take(89)   # R02: 42B + 44B + 3B
        self.ts_created = r.take(16)
        self.ts_modified = r.take(16)
        r.expect0(1, 'before networks')
        nnet = r.u16()
        for _ in range(nnet):
            self.networks.append(Network().parse(r, ver))
        r.expect0(1, 'after networks')
        # POU 局部符号表（局部变量表）：条目 = 02 00 + 名字 + …
        self.symbols = []
        nsym = r.u16()
        for _ in range(nsym):
            self.symbols.append(self._parse_pou_symbol(r, ver))
        r.expect0(4, 'POU tail null4')
        r.expect(b'\x01\x00\x00\x00', 'POU tail 01')
        r.expect(b'\x64\x00\x00\x00', 'POU tail 100')
        return self

    @staticmethod
    def _parse_pou_symbol(r: R, ver: str):
        """POU 内局部符号表条目（37B 空行实测；语义字段见 wpyoga Symbol Table.md）。"""
        start = r.p
        r.expect(b'\x02\x00', 'pou symbol marker')
        name = r.str16()
        r.expect0(1, 'pou symbol name null')
        r.expect(b'\x01\x02', 'pou symbol 01 02')
        r.u8()
        t2 = r.u16(); t1 = r.u8()
        r.take(2); off = r.u32(); r.take(4); t4 = r.take(4); r.u8()
        comment = r.str16()
        b02 = r.u8(); direction = r.u8()
        tail = r.take(7)                   # bitfield2 + flags2 + b1 + b2 + null
        return {'name': name, 't2': t2, 't1': t1, 'off': off, 't4': t4,
                'comment': comment, 'dir': direction, 'tail': tail,
                'size': r.p - start}

    def desc(self) -> str:
        kind = {0x03e8: 'MAIN', 0x03e9: 'SBR', 0x03ea: 'INT'}.get(self.type, f'{self.type:#x}')
        idx = '' if self.type == 0x03e8 else f'_{self.index}'
        return f'{kind}{idx} "{gbk(self.name)}"'


# ---------------------------------------------------------------- 独立符号表 / 状态表 / 数据块

def parse_indep_symbol_entry(r: R):
    start = r.p
    idx = r.u16()
    r.expect(b'\x02\x00', 'symbol entry marker')
    name = r.str16()
    flags4 = r.take(4)
    typesz = r.take(2)
    memloc = r.take(2)
    r.u8()
    data4 = r.take(4)
    r.expect0(4, 'symbol entry zero4')
    memdesc = r.take(4)
    r.u8()
    comment = r.str16()
    r.expect(b'\x02\x00', 'symbol entry marker2')
    junk = r.str16()
    flags = r.u16()
    return {'idx': idx, 'name': name, 'comment': comment, 'size': r.p - start}


def parse_pou_symbol_entry(r: R):
    """POU Symbols 表条目（比 POU 内条目多 2B 索引，尾部 4B）。"""
    start = r.p
    idx = r.u16()
    r.expect(b'\x02\x00', 'pou-sym marker')
    name = r.str16()
    r.expect0(1, 'pou-sym null')
    r.expect(b'\x01\x02', 'pou-sym 01 02')
    r.u8()
    t2 = r.u16(); t1 = r.u8()
    r.take(2); off = r.u32(); r.take(4); t4 = r.take(4); r.u8()
    comment = r.str16()
    b02 = r.u8(); direction = r.u8()
    tail = r.take(4)
    return {'idx': idx, 'name': name, 't2': t2, 'off': off, 't4': t4,
            'comment': comment, 'size': r.p - start}


# ---------------------------------------------------------------- 整文件解析

SECTIONS = []  # (name, start, end, detail)

def sec(name, start, end, detail=''):
    SECTIONS.append((name, start, end, detail))


def parse_stream(data: bytes, ver: str, project_name: str, show_cells: bool):
    r = R(data)
    t0 = r.p
    editor_ver = r.u8()
    if ver == 'R01':
        enc = r.take(4)
    else:
        enc = r.take(8)
    r.expect(b'\x03', 'stream 03')
    conn = r.take(8)
    r.expect0(1, 'conn null')
    swver = gbk(r.str16())
    r.expect0(1, 'swver null')
    pname = gbk(r.str16())
    r.expect0(1, 'pname null')
    view = r.u8()
    tail3 = r.take(3)
    sec('流头', t0, r.p,
        f'editor={editor_ver:#x} enc={enc.hex(" ")} sw="{swver}" 项目="{pname}" '
        f'视图={["LAD","STL","FBD"][view] if view<3 else view} 站号={conn[0]}')
    if pname != project_name:
        print(f'  !! 流内项目名 "{pname}" 与文件名 "{project_name}" 不一致')

    # ---- 打印机信息（R01 与 R02 均为 1293B 实测）
    p0 = r.p
    r.expect(b'\x01', 'printer marker')
    if ver == 'R01':
        pdata = r.take(148)                # 含 32B 打印机名
        prn = gbk(pdata[:32]).rstrip('\x00')
        d2 = r.take(16)                    # 2×8B 页边距
    else:
        r.expect0(156, 'printer zero156')
        prn = ''
        d2 = r.take(16)                    # 4×4B 页边距
    r.take(10)
    justify = r.take(4)
    hdr256 = r.take(256)
    ftr256 = r.take(256)
    r.expect0(512, 'printer zero512')
    r.expect0(2, 'printer zero2')
    opts = r.take(88 if ver == 'R01' else 80)
    sec('打印机信息', p0, r.p, f'打印机="{prn}" 头={gbk(hdr256[:24]).rstrip(chr(0))!r}')

    # ---- 时间戳组1
    p0 = r.p
    ts = [r.take(16) for _ in range(2)]
    r.expect(b'\x01', 'ts sep')
    ts += [r.take(16) for _ in range(2)]
    sec('时间戳组1', p0, r.p, ' | '.join(ts16(t) for t in ts))

    # ---- 系统块
    p0 = r.p
    magic = r.u16()
    want = {'R01': 0x030f, 'R02': 0x060f, 'R03': 0x0613}[ver]
    if magic != want:
        raise ValueError(f'系统块魔数 {magic:#06x} != {want:#06x}')
    r.expect0({'R01': 35, 'R02': 44, 'R03': 44}[ver], 'sb null')
    r.expect(b'\x00\x01', 'sb 00 01')
    r.expect(b'\x02', 'sb 02')
    station = r.u32()
    baud = r.u32()
    r.expect0(8, 'sb null8')
    r.expect(b'\x01', 'sb 01')
    ret = r.take(120)                      # 保持区 6×20B
    sbver = r.u8()
    priv = r.u32()
    sersec = r.u32()
    pwdlen = {'R01': 4, 'R02': 22, 'R03': 34}[ver]
    pwd = r.take(pwdlen)
    r.expect(b'\x01', 'sb 01b')
    bg = r.u32()
    r.expect(b'\x01', 'sb 01c')
    unk = r.u8()
    startup = r.u8()
    r.expect0(2, 'sb null2')
    misshw = r.u32()
    hwerr = r.u32()
    r.expect(b'\x03', 'sb 03')
    ip = r.take(80)
    r.expect0(16, 'sb null16')
    if ver == 'R01':
        r.expect0(1, 'sb r01 null')
        r.expect0(8, 'sb r01 unk8')
        r.expect(b'\x64\x00\x00\x00', 'sb r01 100')
        r.expect0(4, 'sb r01 null4')
        r.expect(b'\x03\x00\x00\x00', 'sb r01 03')
        r.expect0(32, 'sb r01 null32')
        r.expect(b'\x00\x01', 'sb r01 00 01')
        cpu_desc = '(R01 无 CPU 配置段)'
    else:
        r.expect0(1, 'sb cpu null')
        r.take(12)
        cputype = r.take(2)
        r.expect(b'\x00\x80', 'sb 00 80')
        cpuv = r.u8()
        r.expect(b'\x01\x00', 'sb 01 00')
        r.expect0(30, 'sb cpu null30')
        plctype = r.take(2)
        r.expect(b'\x00\x80', 'sb 00 80 b')
        r.expect(b'\x01\x00\x00\x00', 'sb 01 4')
        r.expect0(4, 'sb cpu null4')
        pvlen = r.u8()
        plcver = gbk(r.take(pvlen))
        if cpuv == 7:
            r.take(24)
        r.expect(b'\x01\x01\x00\x00\x00\x00', 'sb cpu tail6')
        # 数字量输入配置
        r.expect(b'\x02', 'sb DI 02')
        din = r.u16()
        r.expect0(2, 'sb DI null')
        r.take(din * 2)
        # 数字量输出配置
        r.expect(b'\x01', 'sb DO 01')
        freeze = r.u32()
        r.expect(b'\x01', 'sb DO 01b')
        don = r.u16()
        r.take(don * 4)
        r.expect0(2, 'sb DO null')
        cpu_desc = f'CPU类型={cputype.hex(" ")} PLC固件="{plcver}" DI={din} DO={don}'
    # 信号板：未配置 = 4B 任意 + 4B 00
    sb_hdr = r.take(8)
    sbs = []
    if struct.unpack('<I', sb_hdr[4:])[0] == 1:
        raise ValueError('配置了信号板：解析器未覆盖（样本均未配置）')
    # 扩展模块
    nem = r.u32()
    ems = []
    for _ in range(nem):
        em = r.take(8)
        ems.append(struct.unpack('<I', em[4:])[0])
        if ems[-1] == 1:
            raise ValueError('配置了扩展模块：解析器未覆盖（样本均未配置）')
    nrec = r.u32()
    r.take(nrec * 8)
    if ver == 'R03':
        r.take(14)
        m = r.u32()
        r.take(m * 4)
    sec('系统块', p0, r.p,
        f'站号={station} 波特率={baud} 保持区6组 权限={priv} 后台={bg}% {cpu_desc} '
        f'信号板={"无" if not any(sb_hdr[4:]) else "有"} 扩展模块={nem}组(均未配置)')

    # ---- 时间戳组2
    p0 = r.p
    tsv = r.u8()
    ts = [r.take(16) for _ in range(4)]
    sec('时间戳组2', p0, r.p, f'ver={tsv} ' + ' | '.join(ts16(t) for t in ts))

    # ---- 程序块
    p0 = r.p
    pbv = r.u8()
    npou = r.u16()
    sec('', p0, p0, '')   # 占位，稍后替换
    pous = []
    if ver == 'R01':
        for _ in range(npou):
            q0 = r.p
            pou = POU().parse(r, ver)
            pous.append(pou)
            ncells = sum(len(n.cells) for n in pou.networks)
            sec(f'  POU {pou.desc()}', q0, r.p,
                f'{len(pou.networks)} 网络 {ncells} 单元格 局部符号{len(pou.symbols)}项')
            if show_cells:
                for n in pou.networks:
                    print(f'      {n.desc()}')
                    for c in n.cells:
                        print(f'        {c.desc()}')
        SECTIONS[-npou - 1] = ('程序块', p0, r.p, f'ver={pbv} POU数={npou}')
    else:
        # R02 库文件：POU 体受保护（库密码），逐个头扫描识别
        SECTIONS.pop()
        pous = parse_library_pous(data, r, npou, show_cells)
        sec('程序块', p0, r.p, f'ver={pbv} POU数={npou}（库 POU 体受密码保护，按头扫描）')

    # ---- 符号表
    if ver != 'R01' and data[r.p] != 0x06:
        # 库文件：POU 体受密码保护 → 程序块余部 + 库符号表(0xbba)等按锚点分段，
        # 未覆盖段标为不透明（生成器只面向 R01 项目骨架，无需理解库内部）。
        import re as _re
        tail_start = r.p
        m_sym = _re.search(rb'\x06[\x00-\x10]\x00\x08[\xb8-\xbb]\x0b', data[r.p:])
        if m_sym:
            s0 = r.p + m_sym.start()
            sec('  （库 POU 受保护体区域）', tail_start, s0, '库密码保护，不透明')
            # 库符号表区：06+count+表(08 ba 0b …内嵌库 GUID…)，文档未覆盖 → 不透明至 CPU 信息
            m_cpu = _re.search(rb'[\x07-\x10]\x00CPU [A-Za-z0-9]{4,6}\x00', data[s0:])
            if m_cpu:
                c0 = s0 + m_cpu.start()
                sec('  库符号表区(0xbba)', s0, c0, '库格式，文档未覆盖，不透明')
                # CPU 信息
                cputype = gbk(struct.unpack('<H', data[c0:c0 + 2])[0] and data[c0 + 2:c0 + 2 + data[c0]] or b'')
                r.p = c0
                cputype = gbk(r.str16())
                r.expect0(1, 'cpu null')
                cpuver = gbk(r.str16())
                flen = r.u16()
                r.take(flen)
                sec('  CPU 信息', c0, r.p, f'"{cputype}" 固件="{cpuver}" 特性表={flen}B')
                r.expect0(2, 'after CPU info')
                sec('  （库尾部配置）', r.p, len(data), '不透明（含库 GUID 尾记）')
                r.p = len(data)
            else:
                sec('  库符号表区及其余尾部', s0, len(data), '不透明')
                r.p = len(data)
        else:
            sec('  （库尾部）', tail_start, len(data), '不透明')
            r.p = len(data)
        sec('符号表区及以后', tail_start, r.p, '库文件未逐段解析')
        return pous
    p0 = r.p
    stv = r.u8()
    ntab = r.u16()
    tabs = []
    for _ in range(ntab):
        t0 = r.p
        tv = r.u8()
        ttype = r.u16()
        r.expect0(2, 'symtab null2')
        tidx = r.u16()
        tt2 = r.u16()
        r.expect0(22 if ver != 'R01' else 18, 'symtab nullN')
        r.expect(b'\x02\x00', 'symtab 02 00')
        tname = gbk(r.str16())
        r.expect0(18, 'symtab null18')
        r.expect(b'\xff\xff\xff\xff', 'symtab ffffffff')
        ne = r.u16()
        esz = []
        for _ in range(ne):
            if ttype == 0x0bb9:            # POU Symbols
                e = parse_pou_symbol_entry(r)
            else:
                e = parse_indep_symbol_entry(r)
            esz.append(e)
        tabs.append((tname, ttype, ne, t0, r.p))
        sec(f'  符号表 "{tname}"', t0, r.p,
            f'类型={ttype:#x}({ttype == 0x0bb9 and "POU Symbols" or "用户"}) 条目={ne}')
    sec('符号表区', p0, r.p, f'ver={stv} 表数={ntab}')

    # ---- 状态表
    p0 = r.p
    r.expect(b'\x03', 'status chart id')
    r.expect(b'\x01\x00\x00\x00', 'status chart 01')
    nch = r.u16()
    for _ in range(nch):
        c0 = r.p
        cv = r.u8()
        ctyp = r.u16()
        assert ctyp == 0x0fa0, hex(ctyp)
        r.expect0(2, 'chart null2')
        cidx = r.u16()
        ct2 = r.u16()
        r.expect0(22 if ver != 'R01' else 18, 'chart nullN')
        r.expect(b'\x02\x00', 'chart 02 00')
        cname = gbk(r.str16())
        r.expect0(8, 'chart null8')
        ne = r.u16()
        for _ in range(ne):
            parse_status_entry(r, ver)
        sec(f'  状态表 "{cname}"', c0, r.p, f'条目={ne}')
    sec('状态表区', p0, r.p, f'表数={nch}')

    # ---- 数据块
    p0 = r.p
    r.expect(b'\x02', 'data block id')
    npg = r.u16()
    for _ in range(npg):
        d0 = r.p
        dv = r.u8()
        dtyp = r.u16()
        assert dtyp == 0x1388, hex(dtyp)
        r.expect0(2, 'page null2')
        didx = r.u16()
        dt2 = r.u16()
        r.expect0(22 if ver != 'R01' else 18, 'page nullN')
        pver = r.u16()
        dname = gbk(r.str16())
        r.expect0(4, 'page null4')
        dauthor = gbk(r.str16())
        if ver == 'R01':
            r.take(22)
        else:
            r.take(86)                     # 2 盐 + 20 + 64
        ne = r.u16()
        for _ in range(ne):
            parse_data_entry(r, ver)
        av = r.u8()                        # 02: R03; 00: R01/R02
        ne2 = r.u16()
        for _ in range(ne2):
            parse_data_aux(r, ver)
        # 注：wpyoga 提到页尾还有 "2B size + nB 未知数据"，R01 模板中不存在（实测）；
        # 数据块区结束后紧跟 2B 00 00 结束标记。
        sec(f'  数据页 "{dname}"', d0, r.p, f'条目={ne}+{ne2}')
    r.expect0(2, 'data block end null2')
    sec('数据块区', p0, r.p, f'页数={npg}')

    # ---- CPU 信息
    r.expect0(1, 'before CPU info')
    p0 = r.p
    cputype = gbk(r.str16())
    r.expect0(1, 'cpu null')
    cpuver = gbk(r.str16())
    flen = r.u16()
    r.take(flen)
    sec('CPU 信息', p0, r.p, f'"{cputype}" 固件="{cpuver}" 特性表={flen}B')
    r.expect0(2, 'after CPU info')

    # ---- 尾部配置段（模板均为默认值；生成器原样保留，解析器按锚点切分）
    p0 = r.p
    parse_tail(data, r, ver)
    sec('尾部配置区', p0, r.p, '运动/PID/HSC/PWM 等（模板默认，原样保留）')

    return pous


def parse_status_entry(r: R, ver: str):
    """状态表条目（wpyoga Status Chart.md 只给出头部；模板空行实测变长 82~89B，
    以 4B 终止值 4b 00 00 00 锚定，内部为地址/格式/注释字段——未逐域细分）。"""
    start = r.p
    idx = r.u16()
    r.expect(b'\x01\x02\x03\x01', 'status entry magic')
    r.expect(b'\x02\x00', 'status entry 02 00')
    r.expect0(2, 'status entry null2')
    body = r.b
    end = body.find(b'\x4b\x00\x00\x00', r.p)
    if end < 0:
        raise ValueError(f'@{start} 状态表条目未找到 4b 00 00 00 终止值')
    r.p = end + 4
    return r.p - start


def parse_data_entry(r: R, ver: str):
    """数据页条目（空行：02 00 + 4null + 01 00 00 00 + 00 + 4null + 01 01 + 00 00）。"""
    idx = r.u16()
    kind = r.u16()
    r.take(4)
    r.expect(b'\x01\x00\x00\x00', 'data entry 01')
    r.u8()
    r.expect0(4, 'data entry null4')
    r.expect(b'\x01\x01', 'data entry 01 01')
    n = r.u16()
    if n:
        # variable 项
        r.expect(b'\x00\x00', 'data var idx')
        r.u8()
        r.expect(b'\x03\x01\x00\x00', 'data var magic')
        r.expect0(2, 'data var null')
        r.u8()
        r.u32(); r.take(4); r.expect0(3, 'data var null3'); r.u32()
        for _ in range(n - 1):
            r.u16(); r.u8()
            r.expect(b'\x03\x01\x00\x00', 'data val magic')
            r.expect0(2, 'data val null')
            r.u8()
            r.u32(); r.take(4); r.u32()
            sl = r.u8()
            r.take(sl)


def parse_data_aux(r: R, ver: str):
    """数据页注释辅助条目。"""
    if ver == 'R03':
        r.take(4)
    r.u16()
    r.u16()
    r.u16()
    r.u16()
    r.u8()
    cmt = r.str16()


def parse_library_pous(data: bytes, r: R, npou: int, show_cells: bool):
    """R02 库文件程序块：POU 体被库密码保护，按 POU 头模式扫描出目录。

    头模式：08 (e8|e9|ea) 03 00 00 + u16 索引 + 4B 标志 + 16B 库 GUID。
    完整 POU（flag4=00 02 00 00）含 0d 00 版本 + 名字/作者/厂商串 + 保护散列 + 加密体；
    迷你记录（flag4=02 00 00 00）仅名字+头，疑似别名/桩。
    """
    import re
    base = r.p
    pat = re.compile(rb'\x08[\xe8\xe9\xea]\x03\x00\x00')
    cands = []
    for m in pat.finditer(data, base):
        off = m.start()
        idx = struct.unpack('<H', data[off + 5:off + 7])[0]
        flag = struct.unpack('<I', data[off + 7:off + 11])[0]
        guid = data[off + 11:off + 27]
        nl = struct.unpack('<H', data[off + 33:off + 35])[0]
        name = data[off + 35:off + 35 + nl]
        ok = nl <= 64 and all(32 <= c < 127 for c in name)
        cands.append((off, idx, flag, guid, nl, name, ok))
    # 节目录：以名字可读者为完整 POU；迷你记录为别名
    pous = []
    for off, idx, flag, guid, nl, name, ok in cands:
        kind = {0x03e8: 'MAIN', 0x03e9: 'SBR', 0x03ea: 'INT'}.get(
            struct.unpack('<H', data[off + 1:off + 3])[0], '?')
        if ok and nl > 0:
            pous.append({'off': off, 'idx': idx, 'name': gbk(name), 'kind': kind, 'mini': False})
        elif flag == 0x02:
            pous.append({'off': off, 'idx': idx, 'name': '', 'kind': kind, 'mini': True})
    for i, p in enumerate(pous):
        end = pous[i + 1]['off'] if i + 1 < len(pous) else None
        sec(f'  POU {p["kind"]}_{p["idx"]} {p["name"]!r}' + (' [别名/桩]' if p['mini'] else ' [受保护体]'),
            p['off'], end if end else p['off'], '')
    if pous:
        r.p = pous[-1]['off']              # 调用方按符号表标记继续
    return pous


def parse_tail(data: bytes, r: R, ver: str):
    """尾部配置段：运动/PID/HSC/PWM/TD/…，按文档结构走查（v1.x 模板实测）。"""
    start = r.p
    # 未知数据 1：4null + 01 00 00 00 + 00 + 16B(MD5 样散列) + 01 00 00 00 + 00 + 01
    r.expect0(4, 'unk1 null4')
    r.expect(b'\x01\x00\x00\x00', 'unk1 01')
    r.expect0(1, 'unk1 null')
    h = r.take(16)
    r.expect(b'\x01\x00\x00\x00', 'unk1 01b')
    r.expect0(1, 'unk1 nullb')
    r.expect(b'\x01', 'unk1 01c')
    sec('  未知数据1(含16B散列)', start, r.p, h.hex(' '))

    # 运动配置：u32 记录数 + n 记录（v1.x: 3×562B；v2.x: 4×715B）
    m0 = r.p
    nmot = r.u32()
    recsz = 562 if ver == 'R01' else 715
    for _ in range(nmot):
        r.take(recsz)
    sec('  运动配置', m0, r.p, f'{nmot} 记录 × {recsz}B（模板默认）')

    # PID 配置：01 + u32 个数 + n×274B + "PID_EXE" + 42B
    p0 = r.p
    r.expect(b'\x01', 'pid 01')
    npid = r.u32()
    r.take(npid * (276 if ver == "R01" else 274))
    pexe = r.str16()
    r.take(42 if ver != "R01" else 38)  # v1.x 尾少4B
    sec('  PID 配置', p0, r.p, f'{npid} 回路（模板默认） {gbk(pexe)}')

    # HSC 配置：v1.x 实测 = 01 + u32 个数 + n×120B（记录头 02 01）；
    # v2.x 文档 = 04 + 04 00 00 00 + u32 个数 + n 记录（记录头 04 01）
    h0 = r.p
    if ver == 'R01':
        r.expect(b'\x01', 'hsc 01')
        nhsc = r.u32()
        for _ in range(nhsc):
            parse_hsc_record(r, ver, with_flags=False)
    else:
        r.expect(b'\x04', 'hsc 04')
        r.expect(b'\x04\x00\x00\x00', 'hsc 04 4')
        nhsc = r.u32()
        for _ in range(nhsc):
            parse_hsc_record(r, ver, with_flags=False)
    sec('  HSC 配置', h0, r.p, f'{nhsc} 路（模板默认）')

    # PWM 配置：01 + u32 + n×59B（v1.x 模板实测 3 路）
    w0 = r.p
    r.expect(b'\x01', 'pwm 01')
    npwm = r.u32()
    r.take(npwm * 59)
    sec('  PWM 配置', w0, r.p, f'{npwm} 路（模板默认）')

    # 其余尾部（TD200、HSC#2、未知数据、末尾填充）：v1.x 布局文档未覆盖，
    # 模板默认内容——生成时原样保留，此处按不透明块处理。
    t0 = r.p
    rest = len(data) - r.p
    r.take(rest)
    sec('  TD200/其余默认配置(v1.x未细分)', t0, r.p, f'{rest}B（模板默认，原样保留）')


def parse_hsc_record(r: R, ver: str, with_flags: bool):
    r.expect(b'\x02\x01' if ver == 'R01' else b'\x04\x01', 'hsc rec marker')
    r.expect0(4, 'hsc rec null4')
    r.expect(b'\x01', 'hsc rec 01')
    init_name = r.str16()
    r.expect0(2, 'hsc rec null2')
    r.expect(b'\x01\x02\x08\x01', 'hsc rec magic1')
    r.u8()                                # 文档记为长度0a；模板实测 00
    r.expect0(10, 'hsc rec nulls10')
    r.expect(b'\x01\x02\x08\x01', 'hsc rec magic2')
    r.expect0(24, 'hsc rec null24')
    r.expect(b'\x00\x01', 'hsc rec 00 01')
    r.expect0(4, 'hsc rec null4b')
    s1 = r.str16()                          # EXTERN_RESETx
    r.expect0(4, 'hsc rec null4c')
    s2 = r.str16()                          # DIR_CHANGEx
    r.expect0(4, 'hsc rec null4d')
    s3 = r.str16()                          # COUNT_EQx
    r.expect0(4, 'hsc rec null4e')
    flag = r.u32()
    idx = r.u32()
    nl = r.u8()
    renamed = r.take(nl)
    if with_flags:
        r.u32()
        r.u32()


# ---------------------------------------------------------------- 外层

def parse_file(path: str, show_cells: bool = False):
    raw = open(path, 'rb').read()
    magic = raw[:4]
    verstr = raw[4:16].decode('ascii', errors='replace')
    hdr26 = raw[16:42]
    salt = raw[42:44]
    if magic == b'DEM\0':
        hlen, ver = 20, 'R01'
    elif magic == b'SH3\0':
        hlen, ver = 64, 'R02'
    elif magic[:3] == b'GJK':
        hlen, ver = 0, 'GJK'
    else:
        raise ValueError(f'未知魔数 {magic!r}')
    phash = raw[44:44 + hlen]
    usize = struct.unpack('<I', raw[44 + hlen:48 + hlen])[0]
    zoff = 48 + hlen
    data = zlib.decompress(raw[zoff:])
    protected = not (salt == b'\x00\x00' and not any(phash))
    print(f'文件: {path}')
    print(f'  外层: 魔数={magic!r} 版本="{verstr}" 格式={ver} 盐={salt.hex()} '
          f'散列位={hlen}B 密码保护={"是" if protected else "否"}')
    print(f'  外层26B: {hdr26.hex(" ")}'
          + ('' if not any(hdr26) else '  <- 非零（库 GUID 等）'))
    print(f'  zlib: 声明解压大小={usize} 实际={len(data)} 压缩流={len(raw) - zoff}B '
          f'@{zoff}..{len(raw)}')
    if len(data) != usize:
        print('  !! 解压大小不符')

    import os
    pname = os.path.splitext(os.path.basename(path))[0]
    SECTIONS.clear()
    pous = parse_stream(data, ver, pname, show_cells)

    print('  节区清单:')
    for name, s, e, detail in SECTIONS:
        if not name:
            continue
        print(f'    [{s:6d}..{e:6d}] {e - s:6d}B  {name}  {detail}')
    print(f'  合计: {len(data)}B')
    return data, ver, pous


def main():
    ap = argparse.ArgumentParser(description='Micro/WIN SMART .smart/.smartlib 解析器')
    ap.add_argument('files', nargs='+')
    ap.add_argument('--cells', action='store_true', help='打印网络/单元格细节')
    ap.add_argument('--dump-hex', nargs=2, metavar=('OFF', 'LEN'), help='十六进制转储流内区域')
    args = ap.parse_args()
    for f in args.files:
        data, ver, pous = parse_file(f, args.cells)
        if args.dump_hex:
            off, ln = int(args.dump_hex[0], 0), int(args.dump_hex[1], 0)
            seg = data[off:off + ln]
            for o in range(0, len(seg), 16):
                chunk = seg[o:o + 16]
                asc = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
                print(f'  {off + o:6d}  {chunk.hex(" "):<48}  {asc}')
        print()


if __name__ == '__main__':
    main()
