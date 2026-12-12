#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""s7dec.py — S7-200 SMART 代码段反汇编器（验证用原型）
编码规则证据见 docs/bytecode-encoding.md（FormatA-J / FormatOperand / s7200.sig）
用法: python3 s7dec.py <block.bin> [--max N]
"""
import sys

# 面积码（FormatMemoryArea / DecodeMemoryArea）
AREA = {0:'I',1:'Q',2:'M',3:'S',4:'SM',5:'T',6:'C',7:'?',8:'V',9:'T',10:'C',11:'HC',12:'AI',13:'AQ',14:'L',15:'?'}
AREA_BITFLAT = {5,6}  # T/C 位: 平坦位地址

# 紧凑位逻辑 opcode 高4bit（s7200.sig）
COMPACT = {0:'LD',1:'LDN',2:'A',3:'AN',4:'O',5:'ON',6:'=',7:'=I',8:'LDI',9:'LDNI',10:'AI',11:'ANI',12:'OI',13:'ONI'}

# 单字节/扩展 opcode -> (mnemonic, class)
# A=compact B=op+位操作数 C=无操作数 D=描述子+2操作数 E=fe+逐操作数类型字节
# F=op+1B立即数 G=op+2B值 H=op+4B立即数 I=fe+D风格 J=fe+盒调用
OPC = {
 0xe1:('EU','C'), 0xe2:('ED','C'), 0xe3:('NOT','C'),
 0xdc:('ALD','C'), 0xdd:('OLD','C'), 0xde:('LPS','C'), 0xdf:('LRD','C'), 0xe0:('LPP','C'),
 0xfd:('LDS','C'), 0xf0:('NOP','F'), 0xed:('MEND','C'), 0xe9:('RET','C'), 0xea:('CRET','C'),
 0xa5:('WDR','C'), 0xe6:('DISI','C'), 0xe7:('ENI','C'), 0xe5:('RETI','C'),
 0xa6:('TON','D'), 0xa7:('TONR','D'), 0xa8:('CTU','D'), 0xa9:('CTUD','D'),
 0xd8:('MOVB','D'), 0xd9:('MOVW','D'), 0xda:('MOVD','D'),
 0xd5:('CALL','G'), 0xd6:('SBR','G'), 0xcd:('INT','G'), 0xd3:('JMP','G'), 0xd4:('LBL','G'),
 0xe4:('FOR','G'), 0xe8:('NEXT','G'),
}
OPC_FE = {0x1f:('S','E'), 0x20:('SI','E'), 0x21:('R','E'), 0x22:('RI','E'),
          0x0f:('TOF','I'), 0x0d:('TP','I'), 0x23:('CALL','J'), 0x38:('MOVR','I')}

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

def read_D_operand(r, nib):
    """FormatD/DecodeD 的操作数: 描述子 4bit (0=位地址 4=16位值 5=INT 6=UINT ...)"""
    if nib == 0:
        area, addr, bit = read_operand(r, 1)
        return fmt_addr(area,addr,bit,1)
    if nib == 4: return f'#{r.u16()}'
    if nib == 5: return f'#i{r.u16()}'
    if nib == 6: return f'#u{r.u16()}'
    if nib == 7: return '<*ac>'
    if nib == 8: return '<ind>'
    if nib in (9,10,11): return f'<*AC{nib-8}>'
    if nib in (12,13,14,15): return f'AC{nib-12}'
    return f'<n{nib}?>'

def read_J_operand(r, desc):
    """FormatJ 参数: desc16 = 方向|类型|1；字面量 ⟺ 尺寸段(0x380)≥0x280"""
    sz = desc & 0x380
    if sz >= 0x280:                                 # 字面量（0x280=1B/0x300=2B/0x380=4B）
        if sz == 0x280: v = r.u8()
        elif sz == 0x300: v = r.u16()
        else: v = r.u32()
        if (desc & 0x3800) == 0x2000 and sz == 0x380:   # REAL
            import struct as st
            v = st.unpack('>f', st.pack('>I', v))[0]
        return str(v)
    sz = desc & 0x180
    size = {0:1, 0x80:2, 0x100:4, 0x180:8}[sz]
    area, addr, bit = read_operand(r, size)
    return fmt_addr(area, addr, bit, size)

def _step(r, off):
    """解一条指令，返回 (offset, mnemonic, ops, raw)"""
    b = r.u8()
    if b < 0x80:                                    # FormatA 紧凑位逻辑
        b1 = r.u8()
        w = (b<<8)|b1
        op, area = b>>4, (b>>1)&7
        bit, addr = (w>>6)&7, w&0x3f
        if area in AREA_BITFLAT:
            addr, bit = addr*8+bit, 0
        return (off, COMPACT.get(op,f'op{op}'), fmt_addr(area,addr,bit,1), f'{b:02x} {b1:02x}')
    if (b & 0x70) == 0 and b < 0x90:                # 0x80|op: FormatB 大位操作数
        op = b & 0x7f
        if op < 7:
            area, addr, bit = read_operand(r, 1)
            return (off, COMPACT.get(op,f'op{op}'), fmt_addr(area,addr,bit,1), None)
    if b == 0xfe:                                   # 扩展
        b2 = r.u8()
        mn, cls = OPC_FE.get(b2, (f'fe{b2:02x}', '?'))
        if cls == 'E':                              # S/SI/R/RI: [类型][值] × 2
            ops = []
            for _ in range(2):
                t = r.u8()
                if t == 0x01:
                    area, addr, bit = read_operand(r, 1)
                    ops.append(fmt_addr(area,addr,bit,1))
                elif t in (0x40,0x50,0x60,0x70):
                    ops.append(str(r.u8()))
                elif t in (0x44,0x54,0x64,0x74):
                    ops.append(str(r.u16()))
                elif t in (0x48,0x58,0x68,0x78):
                    ops.append(str(r.u32()))
                else:
                    ops.append(f'<t{t:02x}?>'); break
            return (off, mn, ' '.join(ops), None)
        if cls == 'I':                              # fe + 描述子 + 2操作数
            desc = r.u8()
            ops = [read_D_operand(r, desc>>4), read_D_operand(r, desc&0xf)]
            return (off, mn, ' '.join(ops) + f'  ;desc={desc:02x}', None)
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
            return (off, mn, ', '.join(ops), None)
        return (off, mn, '<未实现>', None)
    mn, cls = OPC.get(b, (None,None))
    if mn is None:
        return (off, f'??{b:02x}', '', None)
    if cls == 'C': return (off, mn, '', None)
    if cls == 'F': return (off, mn, str(r.u8()), None)
    if cls == 'G': return (off, mn, str(r.u16()), None)
    if cls == 'H': return (off, mn, str(r.u32()), None)
    if cls == 'D':
        desc = r.u8()
        ops = [read_D_operand(r, desc>>4), read_D_operand(r, desc&0xf)]
        return (off, mn, ' '.join(ops) + f'  ;desc={desc:02x}', None)
    return (off, mn, f'<class {cls}?>', None)

def disasm(code):
    r = Reader(code)
    out = []
    while r.left() > 0:
        off = r.p
        try:
            out.append(_step(r, off))
        except (IndexError, ValueError):
            out.append((off, '<停止:非指令尾部/截断>', '', None))
            break
    return out

if __name__ == '__main__':
    d = open(sys.argv[1],'rb').read()
    L1 = int.from_bytes(d[32:36],'big')   # 修正：[32:36]=代码段长（blob-cracker 实证，原[28:32]是元数据段长）
    code = d[36:36+L1]
    print(f'代码段 {L1}B, 头: {code[:7].hex(" ")}')
    body = code[7:]
    if '--max' in sys.argv:
        limit = int(sys.argv[sys.argv.index('--max')+1], 0)
        body = body[:limit]
    for off, mn, ops, raw in disasm(body):
        print(f'{off+7:06x}: {mn:8s} {ops}')
