#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s7asm.py — S7-200 SMART STL → 字节码 汇编器

编码规则全部来自对 Micro/WIN SMART 官方 DLL 的静态逆向 + 真机块/库记录逐字节验证：
  - compilers.dll        : MW200StlCompiler/LADCompiler 生成 MWInstruction
  - systemdata.dll       : MWInstruction::Assemble → CInstruction::GenerateOpCodes
  - Interface Classes.dll: FormatA..J 编码器 + FormatOperand 操作数编码
  - Communications/s7200.sig : 指令签名库 (mnemonic→指令ID→opcode)
证据见 docs/bytecode-encoding.md 中每条目的函数地址。

用法:
  python3 s7asm.py prog.stl            # 输出 hex 到 stdout（可直接吃 Micro/WIN 导出的 .awl）
  python3 s7asm.py prog.stl --check <block.bin>   # 与真实块代码段比对
支持的 STL（全家族，编码证据见 docs/bytecode-encoding.md §3/§9）:
  位逻辑 LD/LDN/A/AN/O/ON/=（紧凑/长格式自动）+ LDI/LDNI/AI/ANI/OI/ONI/=I
  栈/流程 EU ED NOT ALD OLD LPS LRD LPP LDS MEND RET CRET RETI CRETI STOP END AENO
  定时器/计数器 TON TONR TOF TP CTU CTD CTUD；JMP/LBL；FOR/NEXT；SBR/INT/CALL
  比较全家族 LDB=/LDW=/LDD=/LDR= 及 <> >= <= > <（含 A*/O* 变体；实数含字面量）
  传送 MOVB/MOVW/MOVD/MOVR（含 16#/±十进制/实数字面量源）BIR/BIW
  运算 +I -I +D -D MUL DIV *I /I *D /D +R -R *R /R、INC*/DEC*、字逻辑 AND*/OR*/XOR*/INV*
  移位 SRB..SLD/RRB..RLD、SHRB；转换 BCDI IBCD BTI ITB ITD DTI DTR ROUND TRUNC SQRT SEG…
  块移动 BMB/BMW/BMD、FILL；表 ATT/LIFO/FIFO/FND*；字符串 SCPY/SCAT/SLEN/SSCPY/SFND/CFND
  时钟 TODR/TODW/TODRX/TODWX；事件 ATCH/DTCH/CEVNT；通讯 XMT/RCV/NETR/NETW/GPA/SPA
  CALL SBRn / CALL n / CALL SBRn:名称 / CALL <库>,... (USS_INIT/USS_CTRL 特化)
"""
import re, struct, sys

# ---------- 面积码（FormatMemoryArea @ IClasses 10001fbe / DecodeMemoryArea 10005763）----------
AREA = {'I':0,'Q':1,'M':2,'S':3,'SM':4,'T':5,'C':6,'V':8,'HC':0xb,'AI':0xc,'AQ':0xd,'L':0xe}
AREA_BITFLAT = {5,6}          # T/C 位：平坦位号 (addr=位号>>3, bit=位号&7)
AREA_NONBIT = {'T':9,'C':10}  # T/C 字操作数用码 9/10 且地址×2

# ---------- 紧凑位逻辑 opcode 高4bit（s7200.sig: LD=0 LDN=1 A=2 AN=3 O=4 ON=5 ==6）----------
COMPACT = {'LD':0,'LDN':1,'A':2,'AN':3,'O':4,'ON':5,'=':6}
# 立即位触点/线圈（仅 FormatB 长格式）: 87-8d
COMPACT_IMM = {'LDI':0x87,'LDNI':0x88,'AI':0x89,'ANI':0x8a,'OI':0x8b,'ONI':0x8c,'=I':0x8d}
# 无操作数单字节指令 (class C: 仅 opcode 字节)
NOOP = {'EU':0xe1,'ED':0xe2,'NOT':0xe3,'ALD':0xdc,'OLD':0xdd,'LPS':0xde,'LRD':0xdf,
        'LPP':0xe0,'LDS':0xfd,'RET':0xe9,'CRET':0xea,'MEND':0xed,'RETI':0xe5,'WDR':0xa5,
        'ENI':0xe7,'DISI':0xe6,
        'CRETI':0xe4,'STOP':0xec,'END':0xee,'AENO':0xf7,'NEXT':0xe8,
        'SCRE':0xcc,'CSCRE':0xc5}
FE_OP = {'S':0x1f,'SI':0x20,'R':0x21,'RI':0x22}     # class E
TONR_OP = {'TON':0xa6,'TONR':0xa7}                  # class D
FE_TIMER = {'TOF':0x0f,'TP':0x0d}                   # class I
MOV_OP = {'MOVB':0xd8,'MOVW':0xd9,'MOVD':0xda}      # class D

# ---------------------------------------------------------------- 扩展指令总表
# mn -> (opcode首字节, 格式类)；格式类 D=op+desc+操作数  I=fe op+desc+操作数  E=fe op+逐操作数类型字节
# opcode 出自 s7200.sig（docs/sig-instructions.tsv），格式类与操作数尺寸实证见 docs/bytecode-encoding.md
INS_D = {   # 单字节 opcode + FormatD
 # 定时器/计数器（TON/TONR/CTU/CTUD 首操作数强制值语义: FormatD @100067ee 特判 0x357/0x358/0x2bc/0x2be）
 'TON':0xa6,'TONR':0xa7,'CTU':0xa8,'CTUD':0xa9,
 'MOVB':0xd8,'MOVW':0xd9,'MOVD':0xda,
 # 比较 B/W/D 单字节族
 'LDB=':0x91,'AB=':0x93,'OB=':0x95,
 'LDB>=':0x99,'AB>=':0x9d,'OB>=':0xa1,
 'LDB<=':0x97,'AB<=':0x9b,'OB<=':0x9f,
 'LDW=':0x90,'AW=':0x92,'OW=':0x94,
 'LDW>=':0x98,'AW>=':0x9c,'OW>=':0xa0,
 'LDW<=':0x96,'AW<=':0x9a,'OW<=':0x9e,
 'LDD=':0xa2,'AD=':0xb5,'OD=':0xc0,
 'LDD>=':0xa4,'AD>=':0xb7,'OD>=':0xc2,
 'LDD<=':0xa3,'AD<=':0xb6,'OD<=':0xc1,
 # 整数运算
 '+I':0xaa,'+D':0xab,'-I':0xac,'-D':0xad,'MUL':0xae,'DIV':0xaf,
 'INCW':0xb1,'INCD':0xb2,'DECW':0xb3,'DECD':0xb4,'INCB':0xf5,'DECB':0xf6,
 # 字逻辑
 'ANDW':0xb8,'ANDD':0xb9,'ORW':0xba,'ORD':0xbb,'XORW':0xbc,'XORD':0xbd,
 'ANDB':0xf1,'ORB':0xf2,'XORB':0xf3,'INVW':0xbe,'INVD':0xbf,'INVB':0xf4,
 # 转换/表/事件/通讯/时钟/其他
 'BCDI':0xc8,'IBCD':0xc9,
 'ATT':0xfa,'LIFO':0xfb,'FIFO':0xfc,
 'ATCH':0xce,'DTCH':0xcf,
 'TODR':0xdb,'TODW':0xd1,
 'XMT':0xd2,'RCV':0xeb,'NETR':0xd0,'NETW':0xd7,
 'HDEF':0xc3,'PID':0xb0,'SWAP':0xef,
 'LSCR':0xca,'SCRT':0xcb,
}
INS_I = {   # fe 前缀 + FormatI
 'TOF':0x0f,'TP':0x0d,'CTD':0x10,'MOVR':0x38,
 # 实数比较
 'LDR=':0x39,'AR=':0x3c,'OR=':0x3f,
 'LDR>=':0x3b,'AR>=':0x3e,'OR>=':0x41,
 'LDR<=':0x3a,'AR<=':0x3d,'OR<=':0x40,
 'LDR<>':0x61,'AR<>':0x64,'OR<>':0x67,
 'LDR<':0x62,'AR<':0x65,'OR<':0x68,
 'LDR>':0x63,'AR>':0x66,'OR>':0x69,
 # B/W/D 比较扩展族
 'LDB<>':0x46,'AB<>':0x49,'OB<>':0x4c,
 'LDB<':0x47,'AB<':0x4a,'OB<':0x4d,
 'LDB>':0x48,'AB>':0x4b,'OB>':0x4e,
 'LDW<>':0x4f,'AW<>':0x52,'OW<>':0x55,
 'LDW<':0x50,'AW<':0x53,'OW<':0x56,
 'LDW>':0x51,'AW>':0x54,'OW>':0x57,
 'LDD<>':0x58,'AD<>':0x5b,'OD<>':0x5e,
 'LDD<':0x59,'AD<':0x5c,'OD<':0x5f,
 'LDD>':0x5a,'AD>':0x5d,'OD>':0x60,
 # 字符串比较
 'LDS=':0x80,'AS=':0x82,'OS=':0x84,'LDS<>':0x81,'AS<>':0x83,'OS<>':0x85,
 # 实数/整数运算
 '+R':0x32,'-R':0x33,'*R':0x34,'/R':0x35,
 '*I':0x13,'/I':0x14,'*D':0x11,'/D':0x12,
 # 转换
 'SQRT':0x42,'ROUND':0x43,'TRUNC':0x37,'DTR':0x36,
 'BTI':0x6a,'ITB':0x6b,'ITD':0x6c,'DTI':0x6d,
 'SEG':0x31,'DECO':0x09,'ENCO':0x0a,
 'BIR':0x71,'BIW':0x72,
 # 时钟/通讯/事件（推断，样本未出现）
 'TODWX':0x92,'TODRX':0x93,'GPA':0x44,'SPA':0x45,
 'GIP':0x97,'SIP':0x98,'GET':0x99,'PUT':0x9a,
 'HSC':0x0e,'CEVNT':0x8e,'DLED':0x8a,'BITIM':0x8b,'CITIM':0x8c,
 # 字符串
 'SCPY':0x78,'SCAT':0x79,'SLEN':0x7f,
}
INS_E = {   # fe 前缀 + FormatE（逐操作数 [类型字节][值]）
 'BMB':0x17,'BMW':0x18,'BMD':0x15,'BMIR':0xa6,'BMIW':0xa7,
 'FILL':0x19,'FOR':0x16,
 # 移位/循环（真机实证 SLW fe 2e 为 FormatE）
 'SRB':0x27,'SLB':0x28,'RRB':0x25,'RLB':0x26,
 'SRW':0x2d,'SLW':0x2e,'RRW':0x29,'RLW':0x2a,
 'SRD':0x2f,'SLD':0x30,'RRD':0x2b,'RLD':0x2c,
 'SHRB':0x07,
 'ATH':0x0b,'HTA':0x0c,
 'ITA':0x6e,'DTA':0x6f,'RTA':0x70,'RTS':0x7a,'DTS':0x7b,'ITS':0x7c,
 'STR':0x86,'STD':0x87,'STI':0x88,
 'SSCPY':0x89,'SFND':0x7d,'CFND':0x7e,
 'FND=':0x1a,'FND<>':0x1b,'FND>':0x1c,'FND<':0x1d,
}
# class G: op + u16BE
INS_G = {'CALL':0xd5,'SBR':0xd6,'INT':0xcd,'JMP':0xd3,'LBL':0xd4}

# 操作数签名：mn -> [(尺寸, 类别)]；尺寸 1=位 2=B 4=W 8=D 16=R(4B float)
# 类别: a=地址或字面量  ao=仅地址  v=值语义(定时器/计数器号, 强制字面量)  l=仅字面量
SIG = {
 'TON':[(4,'v'),(4,'a')], 'TONR':[(4,'v'),(4,'a')], 'TOF':[(4,'v'),(4,'a')], 'TP':[(4,'v'),(4,'a')],
 'CTU':[(4,'v'),(4,'a')], 'CTUD':[(4,'v'),(4,'a')], 'CTD':[(4,'v'),(4,'a')],
 'MOVB':[(2,'a'),(2,'ao')], 'MOVW':[(4,'a'),(4,'ao')], 'MOVD':[(8,'a'),(8,'ao')],
 'MOVR':[(16,'a'),(8,'ao')], 'BIR':[(2,'a'),(2,'ao')], 'BIW':[(2,'a'),(4,'ao')],
 '+I':[(4,'a'),(4,'a')], '-I':[(4,'a'),(4,'a')], '+D':[(8,'a'),(8,'a')], '-D':[(8,'a'),(8,'a')],
 'MUL':[(4,'a'),(8,'a')], 'DIV':[(4,'a'),(8,'a')],
 '*I':[(4,'a'),(4,'a')], '/I':[(4,'a'),(4,'a')], '*D':[(8,'a'),(8,'a')], '/D':[(8,'a'),(8,'a')],
 '+R':[(16,'a'),(16,'a')], '-R':[(16,'a'),(16,'a')], '*R':[(16,'a'),(16,'a')], '/R':[(16,'a'),(16,'a')],
 'INCW':[(4,'a')], 'DECW':[(4,'a')], 'INCD':[(8,'a')], 'DECD':[(8,'a')],
 'INCB':[(2,'a')], 'DECB':[(2,'a')],
 'ANDW':[(4,'a'),(4,'a')], 'ORW':[(4,'a'),(4,'a')], 'XORW':[(4,'a'),(4,'a')],
 'ANDD':[(8,'a'),(8,'a')], 'ORD':[(8,'a'),(8,'a')], 'XORD':[(8,'a'),(8,'a')],
 'ANDB':[(2,'a'),(2,'a')], 'ORB':[(2,'a'),(2,'a')], 'XORB':[(2,'a'),(2,'a')],
 'INVW':[(4,'a')], 'INVD':[(8,'a')], 'INVB':[(2,'a')],
 'SQRT':[(16,'a'),(8,'ao')], 'ROUND':[(16,'a'),(8,'ao')], 'TRUNC':[(16,'a'),(8,'ao')],
 'DTR':[(8,'a'),(8,'ao')],
 'BTI':[(2,'a'),(4,'ao')], 'ITB':[(4,'a'),(2,'ao')], 'ITD':[(4,'a'),(8,'ao')], 'DTI':[(8,'a'),(4,'ao')],
 'BCDI':[(4,'a'),(4,'ao')], 'IBCD':[(4,'a'),(4,'ao')],
 'ATCH':[(2,'v'),(2,'a')], 'DTCH':[(2,'a')], 'CEVNT':[(2,'a')],
 'SRB':[(2,'a'),(2,'a')], 'SLB':[(2,'a'),(2,'a')], 'RRB':[(2,'a'),(2,'a')], 'RLB':[(2,'a'),(2,'a')],
 'SRW':[(4,'a'),(2,'a')], 'SLW':[(4,'a'),(2,'a')], 'RRW':[(4,'a'),(2,'a')], 'RLW':[(4,'a'),(2,'a')],
 'SRD':[(8,'a'),(2,'a')], 'SLD':[(8,'a'),(2,'a')], 'RRD':[(8,'a'),(2,'a')], 'RLD':[(8,'a'),(2,'a')],
 'SHRB':[(1,'ao'),(1,'ao'),(2,'a')],
 'BMB':[(2,'a'),(2,'a'),(2,'a')], 'BMW':[(4,'a'),(4,'a'),(2,'a')], 'BMD':[(8,'a'),(8,'a'),(2,'a')],
 'BMIR':[(2,'a'),(2,'a'),(2,'a')], 'BMIW':[(2,'a'),(4,'a'),(2,'a')],
 'FILL':[(4,'a'),(4,'a'),(2,'a')],
 'FOR':[(4,'ao'),(4,'a'),(4,'a')],
 'XMT':[(2,'a'),(2,'a')], 'RCV':[(2,'a'),(2,'a')],
 'NETR':[(2,'a'),(2,'a')], 'NETW':[(2,'a'),(2,'a')],
 'GPA':[(4,'a'),(4,'ao')], 'SPA':[(4,'a'),(4,'ao')],
 'TODR':[(2,'ao')], 'TODW':[(2,'ao')], 'TODRX':[(2,'ao')], 'TODWX':[(2,'ao')],
 'SWAP':[(4,'a')], 'DECO':[(2,'a'),(4,'ao')], 'ENCO':[(4,'a'),(2,'ao')],
 'HDEF':[(2,'a'),(2,'a')], 'HSC':[(2,'a')],
 'ATT':[(4,'a'),(4,'a')], 'LIFO':[(4,'a'),(4,'a')], 'FIFO':[(4,'a'),(4,'a')],
 'FND=':[(4,'a'),(4,'a'),(4,'a')], 'FND<>':[(4,'a'),(4,'a'),(4,'a')],
 'FND<':[(4,'a'),(4,'a'),(4,'a')], 'FND>':[(4,'a'),(4,'a'),(4,'a')],
 'PID':[(2,'a'),(2,'a')],
 'LSCR':[(1,'ao')], 'SCRT':[(1,'ao')],
 'SEG':[(2,'a'),(2,'ao')],
 'ATH':[(2,'a'),(2,'a'),(2,'a')], 'HTA':[(2,'a'),(2,'a'),(2,'a')],
 'ITA':[(4,'a'),(2,'a'),(2,'a')], 'DTA':[(8,'a'),(2,'a'),(2,'a')], 'RTA':[(16,'a'),(2,'a'),(2,'a')],
 'RTS':[(2,'a'),(16,'a'),(2,'a')], 'DTS':[(2,'a'),(8,'a'),(2,'a')], 'ITS':[(2,'a'),(4,'a'),(2,'a')],
 'STR':[(16,'a'),(2,'a'),(2,'a')], 'STD':[(8,'a'),(2,'a'),(2,'a')], 'STI':[(4,'a'),(2,'a'),(2,'a')],
 'SCPY':[(2,'a'),(2,'a')], 'SCAT':[(2,'a'),(2,'a')], 'SLEN':[(2,'a'),(2,'a')],
 'SSCPY':[(2,'a'),(2,'a'),(2,'a'),(2,'a')],
 'SFND':[(2,'a'),(2,'a'),(2,'a')], 'CFND':[(2,'a'),(2,'a'),(2,'a')],
 'DLED':[(1,'ao')], 'BITIM':[(8,'ao')], 'CITIM':[(8,'a'),(8,'ao')],
 'S':[(1,'ao'),(2,'l')], 'SI':[(1,'ao'),(2,'l')], 'R':[(1,'ao'),(2,'l')], 'RI':[(1,'ao'),(2,'l')],
}
for _sz, _b in ((2,'B'),(4,'W'),(8,'D'),(16,'R')):
    for _rel in ('=','<>','>=','<=','>','<'):
        for _ld in ('LD','A','O'):
            SIG[f'{_ld}{_b}{_rel}'] = [(_sz,'a'),(_sz,'a')]
for _rel in ('=','<>'):
    for _ld in ('LD','A','O'):
        SIG[f'{_ld}S{_rel}'] = [(2,'a'),(2,'a')]

# ---------------------------------------------------------------- 操作数解析
def parse_num(tok):
    """整数字面量：支持 S7 写法 16#FF / 2#1010 / +5 / -3 / 十进制（int(tok,0) 兜底）"""
    tok = tok.strip()
    m = re.match(r'^16#([0-9A-Fa-f]+)$', tok)
    if m: return ('hex', int(m.group(1), 16))
    m = re.match(r'^2#([01]+)$', tok)
    if m: return ('bin', int(m.group(1), 2))
    return ('dec', int(tok, 0))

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
    """FormatOperand 直接位: 2B [area:4|bit:3|addrhi:1][addrlo:8]；
    addr>0x1ff 时 4B 形式 [F0|bit:3|addr20][area:4|addrhi:4][addrmid:8][addrlo:8]
    （4B 形式实证: 库记录 `f6 80 09 74` = V2420.3）"""
    if code in AREA_BITFLAT:                       # T/C 位: byteoff=平坦位号
        n = bitaddr_byte
        bitaddr_byte, bit = n >> 3, n & 7
    if bitaddr_byte > 0x1ff or code > 0xf:
        return bytes([0xf0 | ((bit & 7) << 1) | ((bitaddr_byte >> 20) & 1),
                      ((code & 0xf) << 4) | ((bitaddr_byte >> 16) & 0xf),
                      (bitaddr_byte >> 8) & 0xff, bitaddr_byte & 0xff])
    b0 = (code << 4) | ((bit & 7) << 1) | ((bitaddr_byte >> 8) & 1)
    return bytes([b0, bitaddr_byte & 0xff])

def enc_addr_operand(code, size, byteoff):
    """FormatOperand 直接非位: 2B [area:4|addrhi:4][addrlo:8]; T/C字×2 HC×4；
    addr>0xfff 时 4B 形式（同位形式去 bit 位）"""
    if code in (9,10): byteoff <<= 1
    elif code == 0xb: byteoff <<= 2
    if byteoff > 0xfff or code > 0xf:
        return bytes([0xf0 | ((byteoff >> 20) & 1),
                      ((code & 0xf) << 4) | ((byteoff >> 16) & 0xf),
                      (byteoff >> 8) & 0xff, byteoff & 0xff])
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

def enc_indirect(tok):
    """*&V100 / &VB20 → mode1 间接指针 4B: [area:5|0][addr:24]（DecodeOperand mode1 分支）"""
    t = tok.strip().upper()
    t = re.sub(r'^\*+&?', '', t)
    t = re.sub(r'^&', '', t)
    m = re.match(r'^([A-Z]{1,2})(B|W|D)(\d+)$', t)
    if m:
        code, size, off, _ = parse_sized_addr(t)
    else:
        m = re.match(r'^([A-Z]{1,2})(\d+)$', t)
        if not m: raise ValueError(f'bad indirect operand {tok}')
        code, off = AREA[m.group(1)], int(m.group(2))
    return bytes([code & 0x1f, (off >> 16) & 0xff, (off >> 8) & 0xff, off & 0xff])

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

# ---------------------------------------------------------------- D/I/E 通用编码
_LITBYTES = {1:1, 2:1, 4:2, 8:4, 16:4}

def _is_float(tok):
    return re.match(r'^[+-]?(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?$', tok.strip()) is not None \
        and ('.' in tok or 'e' in tok.lower())

def _d_operand(tok, sz, kind, ifmt):
    """编码一个 D/I 操作数 → (nibble, bytes)。ifmt=True 时为 I 系（7=REAL 字面量）"""
    tok = tok.strip()
    up = tok.upper()
    m = re.match(r'^AC([0-3])$', up)
    if m: return 0xc + int(m.group(1)), b''
    m = re.match(r'^\*AC([0-3])$', up)
    if m: return 0x8 + int(m.group(1)), b''
    m = re.match(r'^\*AC@(.*)$', up)
    if m: return 0x8, enc_operand(m.group(1))
    m = re.match(r'^\*&(.+)$', up) or re.match(r'^\*([A-Z]{1,2}[BWD]?\d+)$', up)
    if m and not re.match(r'^\*AC', up):
        if ifmt: raise ValueError(f'I 系指令不支持间接指针: {tok}')
        return 0x7, enc_indirect(up)
    if kind == 'v':                                 # 定时器/计数器/中断号：强制值语义，尺寸随签名
        v = up
        if v and v[0] in 'TC' and v[1:].isdigit(): v = v[1:]
        nb = _LITBYTES[sz]
        return 0x4, (int(v, 0) & ((1 << (nb*8)) - 1)).to_bytes(nb, 'big')
    isnum = False
    try:
        fmt, v = parse_num(tok)
        isnum = True
    except ValueError:
        fmt, v = 'dec', 0
    if not isnum and sz == 16 and _is_float(tok):
        if not ifmt: raise ValueError(f'D 系指令不支持 REAL 字面量: {tok}')
        return 0x7, struct.pack('>f', float(tok))
    if not isnum:
        return 0x0, enc_operand(up)                 # 直接地址
    nb = _LITBYTES[sz]
    nib = {'dec':4, 'hex':5, 'bin':6}[fmt]
    return nib, (v & ((1 << (nb*8)) - 1)).to_bytes(nb, 'big')

def enc_di(mn, opb, ifmt, args):
    """FormatD/I: [op] [desc=(n0<<4)|n1] [op0] [op1]；单操作数低半字节补 0xc"""
    sig = SIG[mn]
    if len(args) != len(sig):
        raise ValueError(f'{mn} 需要 {len(sig)} 个操作数, 实到 {len(args)}')
    nibs, body = [], b''
    for i, (tok, (sz, kind)) in enumerate(zip(args, sig)):
        n, b = _d_operand(tok, sz, kind, ifmt)
        nibs.append(n); body += b
    while len(nibs) < 2: nibs.append(0xc)           # FormatD/FormatI 缺省补 0xc
    head = bytes([0xfe, opb]) if ifmt else bytes([opb])
    return head + bytes([(nibs[0] << 4) | nibs[1]]) + body

_ESZ = {1:0x01, 2:0x00, 4:0x00, 8:0x00, 16:0x00}    # 位=01，其余地址=00
_ELITSZ = {1:0x40, 2:0x40, 4:0x44, 8:0x48, 16:0x48}

def enc_e(mn, opb, args):
    """FormatE: fe op (类型字节+操作数)*"""
    sig = SIG[mn]
    if len(args) != len(sig):
        raise ValueError(f'{mn} 需要 {len(sig)} 个操作数, 实到 {len(args)}')
    out = bytes([0xfe, opb])
    for tok, (sz, kind) in zip(args, sig):
        tok = tok.strip(); up = tok.upper()
        m = re.match(r'^AC([0-3])$', up)
        if m:
            out += bytes([0xc0 + (int(m.group(1)) << 4)]); continue
        m = re.match(r'^\*AC([0-3])$', up)
        if m:
            out += bytes([0x80 + (int(m.group(1)) << 4)]); continue
        m = re.match(r'^\*AC@(.*)$', up)
        if m:
            out += bytes([0x80]) + enc_operand(m.group(1)); continue
        m = re.match(r'^\*&(.+)$', up) or re.match(r'^\*([A-Z]{1,2}[BWD]?\d+)$', up)
        if m:
            out += bytes([0x80]) + enc_indirect(up); continue
        isnum = False
        try:
            fmt, v = parse_num(tok); isnum = True
        except ValueError:
            fmt, v = 'dec', 0
        if not isnum and sz == 16 and _is_float(tok):
            out += bytes([0x78]) + struct.pack('>f', float(tok)); continue
        if isnum:
            nb = _LITBYTES[sz]
            tb = _ELITSZ[sz] + {'dec':0, 'hex':0x10, 'bin':0x20}[fmt]
            out += bytes([tb]) + (v & ((1 << (nb*8)) - 1)).to_bytes(nb, 'big')
            continue
        # 地址
        if sz == 1:
            out += bytes([0x01]) + enc_operand(up)
        else:
            out += bytes([0x00]) + enc_operand(up)
    return out

def enc_timer(mn, tnum, pt):
    """TON: a6 44 T#16 PT16 ; TOF: fe 0f 44 T#16 PT16 —— PT 也允许字地址（desc 40）"""
    t = tnum.strip().upper()
    t = t[1:] if t and t[0] in 'TC' else t
    body0 = struct.pack('>H', int(t, 0) & 0xffff)
    try:
        fmt, v = parse_num(pt)
        nib = {'dec':4,'hex':5,'bin':6}[fmt]
        body1 = struct.pack('>H', v & 0xffff)
    except ValueError:
        nib = 0
        body1 = enc_operand(pt)
    head = bytes([TONR_OP[mn]]) if mn in TONR_OP else bytes([0xfe, FE_TIMER[mn]])
    return head + bytes([(0x4 << 4) | nib]) + body0 + body1

def enc_mov(mn, src, dst):
    """MOVB/MOVW/MOVD/MOVR src,dst —— 通用 D/I 编码（地址或字面量源均可）"""
    if mn == 'MOVR':
        return enc_di('MOVR', 0x38, True, [src, dst])
    return enc_di(mn, MOV_OP[mn], False, [src, dst])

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
    if typ == 'i8':  return j_param(mode, ('lit8',), parse_num(tok)[1])
    if typ == 'i32': return j_param(mode, ('lit32',), parse_num(tok)[1])
    if typ == 'r':
        t = tok.strip()
        if _is_float(t):
            return j_param(mode, ('real',), float(t))
        return struct.pack('>H', mode | 0x180 | 1) + enc_operand(t)   # 地址实参（双字）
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

# ---------------------------------------------------------------- 行编码核心
def encode_insn(mn, args):
    """编码一条指令 → bytes。mn 已大写，args 为字符串列表。"""
    if mn in COMPACT:
        return enc_bitop(mn, args[0])
    if mn in COMPACT_IMM:
        return bytes([COMPACT_IMM[mn]]) + enc_operand(args[0])
    if mn in NOOP:
        return bytes([NOOP[mn]])
    if mn in ('S','R','SI','RI'):
        return enc_set_reset(mn, args[0], parse_num(args[1])[1])
    if mn in ('TON','TONR','TOF','TP'):
        return enc_timer(mn, args[0], args[1])
    if mn in INS_D:
        return enc_di(mn, INS_D[mn], False, args)
    if mn in INS_I:
        return enc_di(mn, INS_I[mn], True, args)
    if mn in INS_E:
        return enc_e(mn, INS_E[mn], args)
    if mn == 'CALL':
        target = args[0].upper()
        m = re.match(r'^SBR_?(\d+)(?::[A-Z0-9_]+)?$', target)
        if m:                                    # CALL SBRn / SBRn:名称 → d5 n16 (FormatG)
            return bytes([0xd5]) + struct.pack('>H', int(m.group(1)))
        if target.isdigit():                     # CALL n（s7dec 直出形式）
            return bytes([0xd5]) + struct.pack('>H', int(target))
        if target in USS_LIB:
            return enc_call_lib_text(target, args[1:])
        raise ValueError(f'unknown CALL target {target}')
    if mn in INS_G:                              # SBR/INT/JMP/LBL: op + u16BE
        return bytes([INS_G[mn]]) + struct.pack('>H', parse_num(args[0])[1] & 0xffff)
    if mn == 'NOP':
        return bytes([0xf0, parse_num(args[0])[1] & 0xff])
    raise ValueError(f'unsupported: {mn} {" ".join(args)}')

# .awl 结构性行（非指令）：ORGANIZATION_BLOCK/SUBROUTINE_BLOCK/INTERRUPT_BLOCK/TITLE=/BEGIN/END_*/Network N
_STRUCT_RE = re.compile(
    r'^(?:ORGANIZATION_BLOCK|SUBROUTINE_BLOCK|INTERRUPT_BLOCK|TITLE=|BEGIN|END_|Network\b)',
    re.IGNORECASE)

def _split(ln):
    ln = ln.split('//')[0].split(';')[0].strip()
    if not ln: return None, []
    if _STRUCT_RE.match(ln): return None, []
    parts = re.split(r'[,\s]+', ln)
    return parts[0].upper(), [p for p in parts[1:] if p]

def assemble(lines):
    out = bytearray()
    for ln in lines:
        mn, args = _split(ln)
        if mn is None: continue
        out += encode_insn(mn, args)
    return bytes(out)


# 网络注释行：`// 网络N：标题` 或裸 `Network N`（与 stl2lad.py 的划分一致）
NET_RE = re.compile(r'^\s*(?://\s*)?(?:网络|Network)\s*(\d+)\s*[：:：\-]?\s*(.*)$', re.IGNORECASE)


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
        mn, args = _split(raw)
        if mn is None:
            continue
        before = len(out)
        out += encode_insn(mn, args)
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
