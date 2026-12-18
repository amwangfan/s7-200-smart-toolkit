#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s7dec.py — S7-200 SMART 代码段反汇编器
编码规则证据见 docs/bytecode-encoding.md（FormatA-J / FormatOperand / s7200.sig + 库记录实证）
用法: python3 s7dec.py <block.bin> [--max N]
      python3 s7dec.py --raw <instr-stream.bin>   # 直接反汇编裸指令流
"""
import struct
import sys

# 面积码（FormatMemoryArea @ IClasses 10001fbe / DecodeMemoryArea 10005763）
AREA = {0:'I',1:'Q',2:'M',3:'S',4:'SM',5:'T',6:'C',7:'?',8:'V',9:'T',10:'C',11:'HC',12:'AI',13:'AQ',14:'L',15:'?'}
AREA_BITFLAT = {5,6}  # T/C 位: 平坦位地址

# 紧凑位逻辑 opcode 高4bit（s7200.sig）
COMPACT = {0:'LD',1:'LDN',2:'A',3:'AN',4:'O',5:'ON',6:'=',7:'=I',8:'LDI',9:'LDNI',10:'AI',11:'ANI',12:'OI',13:'ONI'}

# ---------------------------------------------------------------- 指令总表
# 格式类（证据: CInstruction::GenerateOpCodes @ IClasses 10002c52 分派 0..9）：
#   A=紧凑位逻辑 B=80|op+位操作数 C=单字节无操作数 D=op+desc+操作数
#   E=fe op+逐操作数[类型字节][值] F=op+u8 G=op+u16BE H=op+u32BE
#   I=fe op+desc+操作数 J=fe 23 盒调用
# desc 半字节（FormatD @100067ee / FormatI @1000d3e1 写侧；DecodeD @10008a49 / DecodeI @1000d422 读侧）：
#   0=直接地址  4=字面量(auto INT/UINT)  5=字面量(HEX)  6=字面量(type6)
#   7= D系:间接指针(4B) / I系:REAL 字面量(4B)   8=*AC(带操作数)  9/a/b=*AC1/2/3  c/d/e/f=AC0..3
#   单操作数指令低半字节补 0xc（FormatD/FormatI else 分支）
# E 类型字节（FormatE @10004b6f）：
#   00=非位地址 01=位地址 40/44/48=字面量1/2/4B 50/54/58=HEX 60/64/68=type6
#   70/74/78=REAL 80=*AC(带操作数) 90/a0/b0=*AC1/2/3 c0/d0/e0/f0=AC0..3
OPC = {
 0xe1:('EU','C'), 0xe2:('ED','C'), 0xe3:('NOT','C'),
 0xdc:('ALD','C'), 0xdd:('OLD','C'), 0xde:('LPS','C'), 0xdf:('LRD','C'), 0xe0:('LPP','C'),
 0xfd:('LDS','C'), 0xf0:('NOP','F'), 0xed:('MEND','C'), 0xe9:('RET','C'), 0xea:('CRET','C'),
 0xa5:('WDR','C'), 0xe6:('DISI','C'), 0xe7:('ENI','C'), 0xe5:('RETI','C'), 0xe4:('CRETI','C'),
 0xec:('STOP','C'), 0xee:('END','C'), 0xf7:('AENO','C'), 0xcc:('SCRE','C'), 0xc5:('CSCRE','C'),
 0xe8:('NEXT','C'),
 0xa6:('TON','D'), 0xa7:('TONR','D'), 0xa8:('CTU','D'), 0xa9:('CTUD','D'),
 0xd8:('MOVB','D'), 0xd9:('MOVW','D'), 0xda:('MOVD','D'),
 0xd5:('CALL','G'), 0xd6:('SBR','G'), 0xcd:('INT','G'), 0xd3:('JMP','G'), 0xd4:('LBL','G'),
 # 比较族（字节/字/双字；样本实证 91/99/92/a2/c0/b5 等）
 0x91:('LDB=','D'), 0x93:('AB=','D'), 0x95:('OB=','D'),
 0x99:('LDB>=','D'), 0x9d:('AB>=','D'), 0xa1:('OB>=','D'),
 0x97:('LDB<=','D'), 0x9b:('AB<=','D'), 0x9f:('OB<=','D'),
 0x90:('LDW=','D'), 0x92:('AW=','D'), 0x94:('OW=','D'),
 0x98:('LDW>=','D'), 0x9c:('AW>=','D'), 0xa0:('OW>=','D'),
 0x96:('LDW<=','D'), 0x9a:('AW<=','D'), 0x9e:('OW<=','D'),
 0xa2:('LDD=','D'), 0xb5:('AD=','D'), 0xc0:('OD=','D'),
 0xa4:('LDD>=','D'), 0xb7:('AD>=','D'), 0xc2:('OD>=','D'),
 0xa3:('LDD<=','D'), 0xb6:('AD<=','D'), 0xc1:('OD<=','D'),
 # 整数/实数运算（样本实证 aa/ab/b1/b2/b8/bd/f5/f6 等）
 0xaa:('+I','D'), 0xab:('+D','D'), 0xac:('-I','D'), 0xad:('-D','D'),
 0xae:('MUL','D'), 0xaf:('DIV','D'),
 0xb1:('INCW','D'), 0xb2:('INCD','D'), 0xb3:('DECW','D'), 0xb4:('DECD','D'),
 0xf5:('INCB','D'), 0xf6:('DECB','D'),
 # 字逻辑
 0xb8:('ANDW','D'), 0xb9:('ANDD','D'), 0xba:('ORW','D'), 0xbb:('ORD','D'),
 0xbc:('XORW','D'), 0xbd:('XORD','D'),
 0xf1:('ANDB','D'), 0xf2:('ORB','D'), 0xf3:('XORB','D'),
 0xbe:('INVW','D'), 0xbf:('INVD','D'), 0xf4:('INVB','D'),
 # 码制转换
 0xc8:('BCDI','D'), 0xc9:('IBCD','D'),
 # 表/事件/通讯/时钟/其他单字节
 0xfa:('ATT','D'), 0xfb:('LIFO','D'), 0xfc:('FIFO','D'),
 0xce:('ATCH','D'), 0xcf:('DTCH','D'),
 0xdb:('TODR','D'), 0xd1:('TODW','D'),
 0xd2:('XMT','D'), 0xeb:('RCV','D'), 0xd0:('NETR','D'), 0xd7:('NETW','D'),
 0xc3:('HDEF','D'), 0xb0:('PID','D'), 0xef:('SWAP','D'),
 0xca:('LSCR','D'), 0xcb:('SCRT','D'),
}
OPC_FE = {0x1f:('S','E'), 0x20:('SI','E'), 0x21:('R','E'), 0x22:('RI','E'),
          0x0f:('TOF','I'), 0x0d:('TP','I'), 0x23:('CALL','J'), 0x38:('MOVR','I'),
          # 实数比较（样本实证 fe62/fe69/fe5a/fe4f/fe48/fe55 等）
          0x39:('LDR=','I'), 0x3c:('AR=','I'), 0x3f:('OR=','I'),
          0x3b:('LDR>=','I'), 0x3e:('AR>=','I'), 0x41:('OR>=','I'),
          0x3a:('LDR<=','I'), 0x3d:('AR<=','I'), 0x40:('OR<=','I'),
          0x61:('LDR<>','I'), 0x64:('AR<>','I'), 0x67:('OR<>','I'),
          0x62:('LDR<','I'), 0x65:('AR<','I'), 0x68:('OR<','I'),
          0x63:('LDR>','I'), 0x66:('AR>','I'), 0x69:('OR>','I'),
          # B/W/D 比较的不等号族
          0x46:('LDB<>','I'), 0x49:('AB<>','I'), 0x4c:('OB<>','I'),
          0x47:('LDB<','I'), 0x4a:('AB<','I'), 0x4d:('OB<','I'),
          0x48:('LDB>','I'), 0x4b:('AB>','I'), 0x4e:('OB>','I'),
          0x4f:('LDW<>','I'), 0x52:('AW<>','I'), 0x55:('OW<>','I'),
          0x50:('LDW<','I'), 0x53:('AW<','I'), 0x56:('OW<','I'),
          0x51:('LDW>','I'), 0x54:('AW>','I'), 0x57:('OW>','I'),
          0x58:('LDD<>','I'), 0x5b:('AD<>','I'), 0x5e:('OD<>','I'),
          0x59:('LDD<','I'), 0x5c:('AD<','I'), 0x5f:('OD<','I'),
          0x5a:('LDD>','I'), 0x5d:('AD>','I'), 0x60:('OD>','I'),
          # 算术
          0x32:('+R','I'), 0x33:('-R','I'), 0x34:('*R','I'), 0x35:('/R','I'),
          0x13:('*I','I'), 0x14:('/I','I'), 0x11:('*D','I'), 0x12:('/D','I'),
          # 移位/循环（真机实证 SLW fe 2e 为 FormatE：fe 2e 00 80f8 40 04）
          0x27:('SRB','E'), 0x28:('SLB','E'), 0x25:('RRB','E'), 0x26:('RLB','E'),
          0x2d:('SRW','E'), 0x2e:('SLW','E'), 0x29:('RRW','E'), 0x2a:('RLW','E'),
          0x2f:('SRD','E'), 0x30:('SLD','E'), 0x2b:('RRD','E'), 0x2c:('RLD','E'),
          0x07:('SHRB','E'),
          # 转换
          0x42:('SQRT','I'), 0x43:('ROUND','I'), 0x37:('TRUNC','I'),
          0x36:('DTR','I'), 0x6a:('BTI','I'), 0x6b:('ITB','I'), 0x6c:('ITD','I'), 0x6d:('DTI','I'),
          0x31:('SEG','I'), 0x0b:('ATH','E'), 0x0c:('HTA','E'),
          0x6e:('ITA','E'), 0x6f:('DTA','E'), 0x70:('RTA','E'),
          0x7a:('RTS','E'), 0x7b:('DTS','E'), 0x7c:('ITS','E'),
          0x86:('STR','E'), 0x87:('STD','E'), 0x88:('STI','E'),
          # 字符串
          0x78:('SCPY','I'), 0x79:('SCAT','I'), 0x7f:('SLEN','I'), 0x89:('SSCPY','E'),
          0x7d:('SFND','E'), 0x7e:('CFND','E'),
          0x80:('LDS=','I'), 0x82:('AS=','I'), 0x84:('OS=','I'),
          0x81:('LDS<>','I'), 0x83:('AS<>','I'), 0x85:('OS<>','I'),
          # 块移动/填充/FOR（样本实证 fe17/fe19/fe16 为 E 格式）
          0x17:('BMB','E'), 0x18:('BMW','E'), 0x15:('BMD','E'), 0x19:('FILL','E'),
          0xa6:('BMIR','E'), 0xa7:('BMIW','E'), 0x16:('FOR','E'),
          # 表查找
          0x1a:('FND=','E'), 0x1b:('FND<>','E'), 0x1c:('FND>','E'), 0x1d:('FND<','E'),
          # 计数器/时钟/事件/通讯/向导指令（推断，样本未出现）
          0x10:('CTD','I'), 0x92:('TODWX','I'), 0x93:('TODRX','I'),
          0x44:('GPA','I'), 0x45:('SPA','I'), 0x97:('GIP','I'), 0x98:('SIP','I'),
          0x99:('GET','I'), 0x9a:('PUT','I'),
          0x0e:('HSC','I'), 0x8e:('CEVNT','I'),
          0x71:('BIR','I'), 0x72:('BIW','I'),
          0x09:('DECO','I'), 0x0a:('ENCO','I'),
          0x8a:('DLED','I'), 0x8b:('BITIM','I'), 0x8c:('CITIM','I'),
          }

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
# 比较族签名（B/W/D/R × =/<>/>=/<=/>/< × LD/A/O）
for _sz, _b in ((2,'B'),(4,'W'),(8,'D'),(16,'R')):
    for _rel in ('=','<>','>=','<=','>','<'):
        for _ld in ('LD','A','O'):
            SIG[f'{_ld}{_b}{_rel}'] = [(_sz,'a'),(_sz,'a')]
for _rel in ('=','<>'):
    for _ld in ('LD','A','O'):
        SIG[f'{_ld}S{_rel}'] = [(2,'a'),(2,'a')]

def fmt_addr(area, byteoff, bitoff, size):
    a = AREA.get(area, f'a{area}')
    if size == 1:
        if area in AREA_BITFLAT:
            return f"{a}{byteoff}"
        return f"{a}{byteoff}.{bitoff}"
    w = {2:'B',4:'W',8:'D'}.get(size, f's{size}')
    return f"{a}{w}{byteoff}"

class Reader:
    def __init__(self, data, off=0): self.d, self.p = data, off
    def u8(self):
        b = self.d[self.p]; self.p += 1; return b
    def u16(self):
        v = (self.d[self.p]<<8)|self.d[self.p+1]; self.p += 2; return v
    def u32(self):
        v = (self.d[self.p]<<24)|(self.d[self.p+1]<<16)|(self.d[self.p+2]<<8)|self.d[self.p+3]; self.p += 4; return v
    def left(self): return len(self.d) - self.p

def read_operand(r, size):
    """DecodeOperand 的 direct 分支（2字节/4字节形式）"""
    b0 = r.d[r.p]
    if (b0 & 0xf0) == 0xf0:                       # 4字节形式
        w = (b0<<8)|r.d[r.p+1]
        area = (w>>4)&0xf
        addr = ((w&0xf)<<16)|(r.d[r.p+2]<<8)|r.d[r.p+3]
        r.p += 4
        bit = (b0>>1)&7 if size==1 else 0
    else:                                          # 2字节形式
        w = r.u16()
        area = (w>>12)&0xf
        if size == 1:
            bit = (w>>9)&7
            addr = w & 0x1ff
        else:
            bit = 0
            addr = w & 0xfff
    if area in (9,10): addr >>= 1                  # T/C 字 ×2
    elif area == 11: addr >>= 2                    # HC ×4
    if size == 1 and area in AREA_BITFLAT:
        addr = addr*8 + bit; bit = 0               # 平坦位地址
    return area, addr, bit

def read_indirect(r):
    """D 系半字节 7：mode1 间接指针（DecodeOperand mode1 分支）
    常规 4B: [area:5|...][addr:24]；位间接扩展 7B: [..|bit:3|.][area:5|...][addr:32]。"""
    b0 = r.u8()
    if (b0 & 0xf1) == 0xf1 and (r.d[r.p] & 0xc0) == 0xc0:
        bit = (b0 >> 1) & 7
        area = r.u8() & 0x1f
        addr = r.u32()
        return f'&{AREA.get(area,"a%d"%area)}{addr}.{bit}'
    area = b0 & 0x1f
    addr = (r.u8() << 16) | (r.u8() << 8) | r.u8()
    return f'&{AREA.get(area,"a%d"%area)}{addr}'

_LITSZ = {1:1, 2:1, 4:2, 8:4, 16:4}

def _fmt_lit(nib, v, sz):
    if sz == 16:                                   # REAL
        return repr(struct.unpack('>f', struct.pack('>I', v & 0xffffffff))[0])
    if nib == 5:
        return f'16#{v:0{ _LITSZ[sz]*2 }X}'
    if nib == 6:
        return f'2#{v:0{ _LITSZ[sz]*8 }b}'
    # nib4: 有符号十进制（INT 语义）；字节/双字按无符号回显易读
    if sz == 4:
        v = v - 0x10000 if v & 0x8000 else v
        return f'{v:+d}'
    if sz == 8:
        v = v - 0x100000000 if v & 0x80000000 else v
        return f'{v}'
    return str(v)

def read_D_operand(r, nib, sz, kind, mn):
    """FormatD/I 单操作数: 描述子 4bit + 签名尺寸"""
    if nib == 0:
        asz = 1 if sz == 1 else min(sz, 8)
        area, addr, bit = read_operand(r, asz)
        return fmt_addr(area, addr, bit, asz)
    if nib in (4, 5, 6):
        nb = _LITSZ[sz]
        v = r.u8() if nb == 1 else (r.u16() if nb == 2 else r.u32())
        if kind == 'v':                           # 定时器/计数器号（值语义）
            pfx = mn.rstrip('0123456789')         # TON/TOF/CTU... -> T/C 前缀
            if pfx and pfx[0] in ('T','C') and pfx not in ('CALL',):
                return f'{pfx[0]}{v}'
            return str(v)
        return _fmt_lit(nib, v, sz)
    if nib == 7:                                   # D: 间接指针 / I: REAL 字面量（均 4B）
        if sz == 16:
            v = r.u32()
            return repr(struct.unpack('>f', struct.pack('>I', v))[0])
        return '*' + read_indirect(r)
    if nib == 8:
        area, addr, bit = read_operand(r, min(sz, 8))
        return '*AC@' + fmt_addr(area, addr, bit, min(sz, 8))
    if nib in (9, 10, 11):
        return f'*AC{nib-8}'
    if nib in (12, 13, 14, 15):
        return f'AC{nib-12}'
    raise ValueError(f'bad desc nibble {nib}')

# 必须有第二操作数的指令（低半字节 0xc 也按 AC0 显示）；
# 其余指令低半字节 0xc 视作"单操作数补码"，不显示（FormatD/FormatI else 分支补 0xc）
_REQ2 = set('''MOVB MOVW MOVD MOVR BIR BIW
 +I -I +D -D MUL DIV *I /I *D /D +R -R *R /R
 ANDW ORW XORW ANDD ORD XORD ANDB ORB XORB
 SRB SLB RRB RLB SRW SLW RRW RLW SRD SLD RRD RLD
 TON TONR TOF TP CTU CTUD CTD ATCH XMT RCV NETR NETW GPA SPA HDEF PID
 ATT LIFO FIFO DECO ENCO SEG BTI ITB ITD DTI BCDI IBCD SQRT ROUND TRUNC DTR
 SCPY SCAT SLEN'''.split())
for _sz, _b in ((2,'B'),(4,'W'),(8,'D'),(16,'R')):
    for _rel in ('=','<>','>=','<=','>','<'):
        for _ld in ('LD','A','O'):
            _REQ2.add(f'{_ld}{_b}{_rel}')

def read_D_ops(r, mn):
    """desc 字节 + 按签名读各操作数；返回 (desc, [ops])"""
    desc = r.u8()
    sig = SIG.get(mn)
    if sig is None:
        sig = [(4, 'a'), (4, 'a')]
    ops = []
    for i, (sz, kind) in enumerate(sig[:2]):
        nib = (desc >> 4) & 0xf if i == 0 else desc & 0xf
        if i == 1 and nib == 0xc and mn not in _REQ2:
            break                                  # 第二操作数缺省（补码 0xc）
        ops.append(read_D_operand(r, nib, sz, kind, mn))
    return desc, ops

_ETYPENAME = {0x80: '*AC@', 0x90: '*AC1', 0xa0: '*AC2', 0xb0: '*AC3'}

def read_E_ops(r, mn):
    """FormatE: 逐操作数 [类型字节][值]（FormatE @10004b6f / DecodeE @10005fb0）"""
    sig = SIG.get(mn, [(1, 'ao'), (2, 'l')])
    ops = []
    for sz, kind in sig:
        t = r.u8()
        if t == 0x01:
            area, addr, bit = read_operand(r, 1)
            ops.append(fmt_addr(area, addr, bit, 1))
        elif t & 0xc0 == 0x00:
            area, addr, bit = read_operand(r, 8 if sz == 16 else min(sz, 8))
            ops.append(fmt_addr(area, addr, bit, 8 if sz == 16 else min(sz, 8)))
        elif t & 0xc0 == 0x40:
            nb = {0:1, 4:2, 8:4}.get(t & 0xf)
            if nb is None:
                ops.append(f'<t{t:02x}?>'); break
            v = r.u8() if nb == 1 else (r.u16() if nb == 2 else r.u32())
            if (t & 0xf0) == 0x70:
                ops.append(repr(struct.unpack('>f', struct.pack('>I', v))[0]))
            elif (t & 0xf0) == 0x50:
                ops.append(f'16#{v:0{nb*2}X}')
            elif (t & 0xf0) == 0x60:
                ops.append(f'2#{v:0{nb*8}b}')
            else:
                ops.append(str(v))
        elif t == 0x80:
            area, addr, bit = read_operand(r, 8 if sz == 16 else min(sz, 8))
            ops.append('*AC@' + fmt_addr(area, addr, bit, 8 if sz == 16 else min(sz, 8)))
        elif t in (0x90, 0xa0, 0xb0):
            ops.append(f'*AC{(t>>4)-8}')
        elif t in (0xc0, 0xd0, 0xe0, 0xf0):
            ops.append(f'AC{(t>>4)-12}')
        else:
            ops.append(f'<t{t:02x}?>'); break
    return ops

def read_J_operand(r, desc):
    """FormatJ 参数: desc16 = 方向|类型|1；字面量 ⟺ 尺寸段(0x380)≥0x280"""
    sz = desc & 0x380
    if sz >= 0x280:                                 # 字面量（0x280=1B/0x300=2B/0x380=4B）
        if sz == 0x280: v = r.u8()
        elif sz == 0x300: v = r.u16()
        else: v = r.u32()
        if (desc & 0x3800) == 0x2000 and sz == 0x380:   # REAL
            v = struct.unpack('>f', struct.pack('>I', v))[0]
        elif (desc & 0x1800) == 0x800:               # HEX 显示
            v = f'16#{v:X}'
        return str(v)
    sz = desc & 0x180
    size = {0:1, 0x80:2, 0x100:4, 0x180:8}[sz]
    area, addr, bit = read_operand(r, size)
    return fmt_addr(area, addr, bit, size)

def _step(r, off):
    """解一条指令，返回 (offset, mnemonic, ops:list[str], aux)。
    aux: D/I 格式为 desc 字节，紧凑位逻辑为 raw hex，其余为 None。"""
    b = r.u8()
    if b < 0x80:                                    # FormatA 紧凑位逻辑
        b1 = r.u8()
        w = (b<<8)|b1
        op, area = b>>4, (b>>1)&7
        bit, addr = (w>>6)&7, w&0x3f
        if area in AREA_BITFLAT:
            addr, bit = addr*8+bit, 0
        return (off, COMPACT.get(op,f'op{op}'), [fmt_addr(area,addr,bit,1)], f'{b:02x} {b1:02x}')
    if (b & 0x70) == 0 and b < 0x90:                # 0x80|op: FormatB 大位操作数
        op = b & 0x7f
        if op < 7 or 7 <= op <= 0xd:                # 0-6 长格式位逻辑; 7-d = LDI..ONI/=I
            area, addr, bit = read_operand(r, 1)
            mn = COMPACT.get(op) if op < 7 else COMPACT.get(op + 1, f'op{op}')
            return (off, mn, [fmt_addr(area,addr,bit,1)], None)
    if b == 0xfe:                                   # 扩展
        b2 = r.u8()
        if b2 == 0x1e:                              # fe 1e 44: 库 POU 加扰记录（非明文指令）
            return (off, '<库记录fe1e44>', [], None)
        mn, cls = OPC_FE.get(b2, (f'fe{b2:02x}', '?'))
        if cls == 'E':                              # 逐操作数类型字节
            return (off, mn, read_E_ops(r, mn), None)
        if cls == 'I':                              # fe + 描述子 + 操作数
            desc, ops = read_D_ops(r, mn)
            return (off, mn, ops, desc)
        if cls == 'J':                              # 盒调用
            n = r.u8()
            ops = []
            if mn == 'CALL':
                tag = r.u16(); sub = r.u16()        # 03 01 + 库函数POU号
                ops.append(f'<{tag:04x}:{sub}>')
                n -= 1
            for _ in range(n):
                desc = r.u16()
                ops.append(read_J_operand(r, desc))
            return (off, mn, ops, None)
        return (off, mn, ['<未实现>'], None)
    mn, cls = OPC.get(b, (None,None))
    if mn is None:
        return (off, f'??{b:02x}', [], None)
    if cls == 'C': return (off, mn, [], None)
    if cls == 'F': return (off, mn, [str(r.u8())], None)
    if cls == 'G': return (off, mn, [str(r.u16())], None)
    if cls == 'H': return (off, mn, [str(r.u32())], None)
    if cls == 'D':
        desc, ops = read_D_ops(r, mn)
        return (off, mn, ops, desc)
    if cls == 'E':
        return (off, mn, read_E_ops(r, mn), None)
    return (off, mn, [f'<class {cls}?>'], None)

def disasm(code):
    """反汇编整个指令流 → [(off, mn, ops:list[str], aux)]。"""
    r = Reader(code)
    out = []
    while r.left() > 0:
        off = r.p
        try:
            t = _step(r, off)
        except (IndexError, ValueError):
            out.append((off, '<停止:非指令尾部/截断>', [], None))
            break
        out.append(t)
        if t[1] == '<库记录fe1e44>':               # 记录载荷是加扰数据，不是指令
            break
    return out

def _fmt_text(t):
    """(off,mn,ops,aux) → 文本行 ops 段（保持旧版输出风格）。"""
    off, mn, ops, aux = t
    txt = ' '.join(ops)
    if isinstance(aux, int):
        txt += f'  ;desc={aux:02x}'
    return txt

if __name__ == '__main__':
    if sys.argv[1] == '--raw':
        body = open(sys.argv[2], 'rb').read()
        for t in disasm(body):
            print(f'{t[0]:06x}: {t[1]:8s} {_fmt_text(t)}')
        sys.exit(0)
    d = open(sys.argv[1],'rb').read()
    L1 = int.from_bytes(d[32:36],'big')   # 修正：[32:36]=代码段长（blob-cracker 实证，原[28:32]是元数据段长）
    code = d[36:36+L1]
    print(f'代码段 {L1}B, 头: {code[:7].hex(" ")}')
    body = code[7:]
    if '--max' in sys.argv:
        limit = int(sys.argv[sys.argv.index('--max')+1], 0)
        body = body[:limit]
    for t in disasm(body):
        print(f'{t[0]+7:06x}: {t[1]:8s} {_fmt_text(t)}')
