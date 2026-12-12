#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s7asm.py — S7-200 SMART STL → 字节码 最小汇编器原型

编码规则全部来自对 Micro/WIN SMART 官方 DLL 的静态逆向：
  - compilers.dll        : MW200StlCompiler/LADCompiler 生成 MWInstruction
  - systemdata.dll       : MWInstruction::Assemble → CInstruction::GenerateOpCodes
  - Interface Classes.dll: FormatA..J 编码器 + FormatOperand 操作数编码
  - Communications/s7200.sig : 指令签名库 (mnemonic→指令ID→opcode)
证据见 docs/bytecode-encoding.md 中每条目的函数地址。

用法:
  python3 s7asm.py prog.stl            # 输出 hex 到 stdout
  python3 s7asm.py prog.stl --check <block.bin>   # 与真实块代码段比对
支持的 STL（目标子集）:
  LD LDN A AN O ON =  (紧凑/长格式自动选择)
  EU ED NOT ALD OLD LPS LRD LPP
  S bit,n / R bit,n
  TON Tx,PT / TOF Tx,PT
  MOVB/MOVW/MOVD src,dst
  CALL SBRn / CALL <库>,... (USS_INIT/USS_CTRL 特化)
  SBR n / RET / MEND / INT n / RETI
"""
import re, struct, sys

# ---------- 面积码（FormatMemoryArea @ IClasses 10001fbe / DecodeMemoryArea 10005763）----------
AREA = {'I':0,'Q':1,'M':2,'S':3,'SM':4,'T':5,'C':6,'V':8,'HC':0xb,'AI':0xc,'AQ':0xd,'L':0xe}
AREA_BITFLAT = {5,6}          # T/C 位：平坦位号 (addr=位号>>3, bit=位号&7)
AREA_NONBIT = {'T':9,'C':10}  # T/C 字操作数用码 9/10 且地址×2

# ---------- 紧凑位逻辑 opcode 高4bit（s7200.sig: LD=0 LDN=1 A=2 AN=3 O=4 ON=5 ==6）----------
COMPACT = {'LD':0,'LDN':1,'A':2,'AN':3,'O':4,'ON':5,'=':6}
# 无操作数单字节指令 (class C: 仅 opcode 字节)
NOOP = {'EU':0xe1,'ED':0xe2,'NOT':0xe3,'ALD':0xdc,'OLD':0xdd,'LPS':0xde,'LRD':0xdf,
        'LPP':0xe0,'LDS':0xfd,'RET':0xe9,'CRET':0xea,'MEND':0xed,'RETI':0xe5,'WDR':0xa5}
FE_OP = {'S':0x1f,'SI':0x20,'R':0x21,'RI':0x22}     # class E
TONR_OP = {'TON':0xa6,'TONR':0xa7}                  # class D
FE_TIMER = {'TOF':0x0f,'TP':0x0d}                   # class I
MOV_OP = {'MOVB':0xd8,'MOVW':0xd9,'MOVD':0xda}      # class D

def parse_addr(tok):
    """'I0.0'/'V29.2'/'VB20'/'T43'/'SM0.1'/'L63.7' -> (area_code, size, byteoff, bitoff)"""
    m = re.match(r'^([A-Z]{1,3})(\d+)(?:\.(\d+))?$', tok.strip().upper())
    if not m: raise ValueError(f'bad operand {tok}')
    area, num, bit = m.group(1), int(m.group(2)), m.group(3)
    if area in ('T','C','HC') and bit is None:
        return AREA[area], 4, num, 0            # 字访问 (T37 当前值) — 位见下方特判
    if bit is not None:
        code = AREA[area]
        if area in ('T','C'):                    # T/C 位: 平坦位号
            return code, 1, num, 0               # num 已是位号
        return code, 1, num, int(bit)
    # 无位号: B/W/D 后缀必须存在（VB10/VW20/VD24/SMB0...）
    raise ValueError(f'need size suffix or bit: {tok}')

def parse_sized_addr(tok):
    """VB20/VW22/VD24/IB0/QW4/LD60 -> (area,size,byteoff,0)"""
    m = re.match(r'^([A-Z]{1,2})(B|W|D)(\d+)$', tok.strip().upper())
    if not m: raise ValueError(f'bad sized operand {tok}')
    area, sz, num = m.group(1), m.group(2), int(m.group(3))
    size = {'B':2,'W':4,'D':8}[sz]
    code = AREA[area]
    if area in ('T','C'): code = AREA_NONBIT[area]
    return code, size, num, 0

def enc_bit_operand(code, bitaddr_byte, bit):
    """FormatOperand 直接位 2字节形式: [area:4|bit:3|addrhi:1][addrlo:8]"""
    if code in AREA_BITFLAT:                       # T/C 位: byteoff=平坦位号
        n = bitaddr_byte
        bitaddr_byte, bit = n >> 3, n & 7
    b0 = (code << 4) | ((bit & 7) << 1) | ((bitaddr_byte >> 8) & 1)
    return bytes([b0, bitaddr_byte & 0xff])

def enc_addr_operand(code, size, byteoff):
    """FormatOperand 直接非位 2字节形式: [area:4|addrhi:4][addrlo:8]; T/C字×2 HC×4"""
    if code in (9,10): byteoff <<= 1
    elif code == 0xb: byteoff <<= 2
    b0 = (code << 4) | ((byteoff >> 8) & 0xf)
    return bytes([b0, byteoff & 0xff])

def enc_operand(tok, want_bit=None):
    """通用操作数: 自动判位/字节/字/双字"""
    tok = tok.strip().upper()
    if re.match(r'^[A-Z]{1,2}[BWD]\d+$', tok):
        code, size, off, _ = parse_sized_addr(tok)
        return enc_addr_operand(code, size, off)
    m = re.match(r'^([A-Z]{1,3})(\d+)\.(\d+)$', tok)
    if m:
        area, num, bit = m.group(1), int(m.group(2)), int(m.group(3))
        code = AREA[area]
        if area in ('T','C'):
            return enc_bit_operand(code, num, 0)
        return enc_bit_operand(code, num, bit)
    m = re.match(r'^([TC])(\d+)$', tok)
    if m:                                            # T37 位形式
        return enc_bit_operand(AREA[m.group(1)], int(m.group(2)), 0)
    raise ValueError(f'bad operand {tok}')

def enc_bitop(mn, tok):
    """LD/A/O/= 等位逻辑: 紧凑格式优先, V/L/大地址用 0x80|op 长格式"""
    op = COMPACT[mn]
    tok = tok.strip().upper()
    m = re.match(r'^([A-Z]{1,3})(\d+)\.(\d+)$', tok)
    if not m:
        m2 = re.match(r'^([TC])(\d+)$', tok)
        if not m2: raise ValueError(f'{mn} needs bit operand: {tok}')
        area, num = m2.group(1), int(m2.group(2))
        code = AREA[area]
        bitnum = num                                # 平坦位号
        bitaddr_byte, bit = bitnum >> 3, bitnum & 7
        # 紧凑格式: [op:4|area:3|bit:3|addr:6]
        b0 = (op << 4) | ((code & 7) << 1) | ((bit >> 2) & 1)
        b1 = ((bit & 3) << 6) | (bitaddr_byte & 0x3f)
        return bytes([b0, b1])
    area, num, bit = m.group(1), int(m.group(2)), int(m.group(3))
    code = AREA[area]
    if code <= 6 and num <= 63:                     # 紧凑可容纳 (area 0..6, addr 0..63)
        b0 = (op << 4) | ((code & 7) << 1) | ((bit >> 2) & 1)
        b1 = ((bit & 3) << 6) | (num & 0x3f)
        return bytes([b0, b1])
    # 长格式 FormatB: [0x80|op] + 2字节位操作数
    return bytes([0x80 | op]) + enc_bit_operand(code, num, bit)

def enc_set_reset(mn, bit_tok, count):
    """S/R bit,n : fe op [01][位地址2B] [40][计数1B]  (FormatE)"""
    opb = enc_operand(bit_tok)
    return bytes([0xfe, FE_OP[mn], 0x01]) + opb + bytes([0x40, count & 0xff])

def enc_timer(mn, tnum, pt):
    """TON: a6 44 T#16 PT16 ; TOF: fe 0f 44 T#16 PT16  (FormatD/I, desc 0x44=两个16位字面量)"""
    body = bytes([0x44]) + struct.pack('>H', tnum) + struct.pack('>H', pt)
    if mn in TONR_OP: return bytes([TONR_OP[mn]]) + body
    return bytes([0xfe, FE_TIMER[mn]]) + body

def enc_mov(mn, src, dst):
    """MOVB src,dst : d8 00 [src 2B] [dst 2B]  (FormatD, desc 0x00=两操作数均地址)"""
    return bytes([MOV_OP[mn], 0x00]) + enc_operand(src) + enc_operand(dst)

# ---- CALL 盒调用 (FormatJ): fe 23 n [03 01 lib16] (desc16 value)* ----
J_IN, J_INOUT, J_OUT = 0x4000, 0x8000, 0xc000
def j_param(mode, kind, value):
    """kind: ('bit',addr) ('byte'/'word'/'dword',addr) ('lit8'/'lit16'/'lit32'/'real',val)"""
    if kind[0] == 'lit8':   return struct.pack('>H', mode|0x280|1) + bytes([value & 0xff])
    if kind[0] == 'lit16':  return struct.pack('>H', mode|0x300|1) + struct.pack('>H', value & 0xffff)
    if kind[0] == 'lit32':  return struct.pack('>H', mode|0x380|1) + struct.pack('>I', value & 0xffffffff)
    if kind[0] == 'real':   return struct.pack('>H', mode|0x2000|0x380|1) + struct.pack('>f', value)
    if kind[0] == 'bit':    return struct.pack('>H', mode|0x001) + enc_operand(value)
    if kind[0] == 'byte':   return struct.pack('>H', mode|0x080|1) + enc_operand(value)
    if kind[0] == 'word':   return struct.pack('>H', mode|0x100|1) + enc_operand(value)
    if kind[0] == 'dword':  return struct.pack('>H', mode|0x180|1) + enc_operand(value)
    raise ValueError(kind)

USS_LIB = {  # 库函数调用号（样本实测: USS_INIT=1, USS_CTRL=5，随工程库而异）
    'USS_INIT': 1, 'USS_CTRL': 5,
}
# USS 库签名（参数传递方向+类型），证据: 11/212_OB1 样本反汇编 + FormatJ 描述子
# 方向: i=IN(0x4000) o=OUT(0xc000); 类型: b=bit字节(无号) B=字节 W=字 D=双字 i8/i32 const r=REAL
USS_SIG = {
    'USS_INIT':  [('i','i8'),('i','i32'),('i','i8'),('i','i32'),('o','b'),('o','B')],
    'USS_CTRL':  [('i','b'),('i','b'),('i','b'),('i','b'),('i','b'),
                  ('i','i8'),('i','i8'),('i','r'),
                  ('o','b'),('o','B'),('o','W'),('o','D'),('o','b'),('o','b'),('o','b'),('o','b')],
}
def _mk_jparam(diro, typ, tok):
    mode = J_IN if diro == 'i' else J_OUT
    if typ == 'i8':  return j_param(mode, ('lit8',), int(tok, 0))
    if typ == 'i32': return j_param(mode, ('lit32',), int(tok, 0))
    if typ == 'r':   return j_param(mode, ('real',), float(tok))
    if typ == 'b':   return j_param(mode, ('bit',), tok)
    if typ == 'B':   return j_param(mode, ('byte',), tok)
    if typ == 'W':   return j_param(mode, ('word',), tok)
    if typ == 'D':   return j_param(mode, ('dword',), tok)
    raise ValueError(typ)

def enc_call_lib(name, args):
    n = len(args) + 1
    out = bytes([0xfe, 0x23, n, 0x03, 0x01]) + struct.pack('>H', USS_LIB[name])
    for a in args: out += a
    return out

def enc_call_lib_text(name, argtoks):
    sig = USS_SIG[name]
    # STL 形式的首个参数是盒子的 EN（编译时丢弃，不占调用参数）
    if len(argtoks) == len(sig) + 1:
        argtoks = argtoks[1:]
    if len(argtoks) != len(sig):
        raise ValueError(f'{name} 需要 {len(sig)} 个参数, 实到 {len(argtoks)}')
    return enc_call_lib(name, [_mk_jparam(d, t, tok) for (d, t), tok in zip(sig, argtoks)])

def assemble(lines):
    out = bytearray()
    for ln in lines:
        ln = ln.split('//')[0].split(';')[0].strip()
        if not ln: continue
        parts = re.split(r'[,\s]+', ln)
        mn = parts[0].upper()
        args = [p for p in parts[1:] if p]
        if mn in COMPACT:
            out += enc_bitop(mn, args[0])
        elif mn in NOOP:
            out += bytes([NOOP[mn]])
        elif mn in ('S','R','SI','RI'):
            out += enc_set_reset(mn, args[0], int(args[1]))
        elif mn in ('TON','TONR','TOF','TP'):
            t = int(args[0][1:]); pt = int(args[1], 0)
            out += enc_timer(mn, t, pt)
        elif mn in MOV_OP:
            out += enc_mov(mn, args[0], args[1])
        elif mn == 'CALL':
            target = args[0].upper()
            m = re.match(r'^SBR_?(\d+)$', target)
            if m:                                    # 直接 CALL SBRn: d5 n16 (FormatG)
                out += bytes([0xd5]) + struct.pack('>H', int(m.group(1)))
            elif target in USS_LIB:
                out += enc_call_lib_text(target, args[1:])
            else:
                raise ValueError(f'unknown CALL target {target}')
        elif mn == 'SBR':
            out += bytes([0xd6]) + struct.pack('>H', int(args[0]))
        elif mn == 'INT':
            out += bytes([0xcd]) + struct.pack('>H', int(args[0]))
        else:
            raise ValueError(f'unsupported: {ln}')
    return bytes(out)


# 网络注释行：`// 网络N：标题`（与 tools/stl2lad.py 的划分一致）
NET_RE = re.compile(r'^\s*//\s*网络\s*(\d+)\s*[：:：\-]?\s*(.*)$')


def assemble_with_bounds(lines):
    """assemble() + 报告每个网络的指令字节数（sec2 词数组/POU 目录需要）。

    返回 (stream, net_sizes, net_titles)：
      stream     — 与 assemble(lines) 逐字节一致
      net_sizes  — [网络0 字节数, 网络1 字节数, …]（按 `// 网络` 注释切分；
                   注释出现前的指令归入"网络0"）
      net_titles — 每网络的注释标题（可能为空串）
    """
    out = bytearray()
    net_sizes, net_titles = [], []
    cur_size = 0
    cur_open = False  # 是否已有指令进入当前网络

    for raw in lines:
        m = NET_RE.match(raw)
        if m:  # 网络注释：先收口上一个网络
            if cur_open:
                net_sizes.append(cur_size)
                cur_size = 0
            net_titles.append(m.group(2).strip())
            cur_open = True
            continue
        ln = raw.split('//')[0].split(';')[0].strip()
        if not ln:
            continue
        parts = re.split(r'[,\s]+', ln)
        mn = parts[0].upper()
        args = [p for p in parts[1:] if p]
        before = len(out)
        if mn in COMPACT:
            out += enc_bitop(mn, args[0])
        elif mn in NOOP:
            out += bytes([NOOP[mn]])
        elif mn in ('S','R','SI','RI'):
            out += enc_set_reset(mn, args[0], int(args[1]))
        elif mn in ('TON','TONR','TOF','TP'):
            t = int(args[0][1:]); pt = int(args[1], 0)
            out += enc_timer(mn, t, pt)
        elif mn in MOV_OP:
            out += enc_mov(mn, args[0], args[1])
        elif mn == 'CALL':
            target = args[0].upper()
            m2 = re.match(r'^SBR_?(\d+)$', target)
            if m2:
                out += bytes([0xd5]) + struct.pack('>H', int(m2.group(1)))
            elif target in USS_LIB:
                out += enc_call_lib_text(target, args[1:])
            else:
                raise ValueError(f'unknown CALL target {target}')
        elif mn == 'SBR':
            out += bytes([0xd6]) + struct.pack('>H', int(args[0]))
        elif mn == 'INT':
            out += bytes([0xcd]) + struct.pack('>H', int(args[0]))
        else:
            raise ValueError(f'unsupported: {ln}')
        cur_size += len(out) - before
        cur_open = True
    if cur_open:
        net_sizes.append(cur_size)
    while len(net_titles) < len(net_sizes):
        net_titles.append('')
    return bytes(out), net_sizes, net_titles

if __name__ == '__main__':
    lines = open(sys.argv[1], encoding='utf-8').readlines()
    code = assemble(lines)
    if '--check' in sys.argv:
        blk = open(sys.argv[sys.argv.index('--check')+1],'rb').read()
        L1 = int.from_bytes(blk[28:32],'big')
        real = blk[36+7:36+L1]          # 跳过7字节代码段头
        n = min(len(code), len(real))
        same = code[:n] == real[:n]
        print(f'汇编 {len(code)}B vs 真实 {len(real)}B, 前 {n}B 相同: {same}')
        if not same:
            for i in range(n):
                if code[i] != real[i]:
                    print(f'首个差异 @{i:#x}: mine={code[i]:02x} real={real[i]:02x}')
                    print('mine:', code[max(0,i-8):i+16].hex(' '))
                    print('real:', real[max(0,i-8):i+16].hex(' '))
                    break
    else:
        print(code.hex(' '))
