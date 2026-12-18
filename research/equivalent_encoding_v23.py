"""Exact-size 386 encodings: preserve width, EA, segment and LOCK semantics.

No duplicate size/REP prefixes, no changed address-size attribute, and no
unproved SIB base/index swap. Redundant segment prefixes are optional, separately
tagged and never assumed free. Disp-field maps support relocation validation.
"""
from arithmetic_v23 import *
from capstone.x86_const import X86_OP_MEM,X86_OP_REG,X86_OP_IMM
PREFIXES={0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3}
SEGMENTS={'es':0x26,'cs':0x2e,'ss':0x36,'ds':0x3e,'fs':0x64,'gs':0x65}
DETAIL=Cs(CS_ARCH_X86,CS_MODE_32);DETAIL.detail=True


def instruction(data,address=0x1100):return next(DETAIL.disasm(data,address),None)


def ea_key(i):
    op=next((o for o in i.operands if o.type==X86_OP_MEM),None)
    if op is None:return None
    mem=op.mem;base=i.reg_name(mem.base);index=i.reg_name(mem.index)
    default='ss' if (i.addr_size==4 and base in ['ebp','esp']) or (i.addr_size==2 and 'bp' in [base,index]) else 'ds'
    segment=i.reg_name(mem.segment) or default
    terms=collections.Counter()
    if base:terms[base]+=1
    if index:terms[index]+=mem.scale
    return (i.addr_size,op.size,segment,tuple(sorted(terms.items())),mem.disp&((1<<(8*i.addr_size))-1))


def ea_variants(modrm,sib,disp,address_size):
    states={(modrm,sib,disp)}
    for repeat in range(3):
        added=set()
        for mr,sb,ds in states:
            mod=mr>>6;rm=mr&7;reg=mr&0x38
            if mod==3:continue
            no_base=mod==0 and (rm==(5 if address_size==4 else 6) or address_size==4 and rm==4 and sb is not None and sb&7==5)
            if mod==0 and not no_base:
                added.add((0x40|reg|rm,sb,b'\0'));added.add((0x80|reg|rm,sb,bytes(address_size)))
            if mod==1:
                v=int.from_bytes(ds,'little',signed=True);added.add((0x80|reg|rm,sb,(v&((1<<(8*address_size))-1)).to_bytes(address_size,'little')))
                if v==0 and not (rm==(5 if address_size==4 else 6) or address_size==4 and rm==4 and sb&7==5):added.add((reg|rm,sb,b''))
            if mod==2:
                v=int.from_bytes(ds,'little',signed=True)
                if -128<=v<=127:added.add((0x40|reg|rm,sb,(v&255).to_bytes(1,'little')))
            if address_size==4:
                if rm!=4:
                    added.add(((mod<<6)|reg|4,0x20|rm,ds))
                elif sb is not None and (sb>>3)&7==4:
                    for scale in [0,1,2,3]:added.add((mr,(scale<<6)|(4<<3)|(sb&7),ds))
                    if sb&7!=4:added.add(((mod<<6)|reg|(sb&7),None,ds))
        states|=added
    return states


def xadd_to_add(data,allow_segment_prefix=False):
    old=instruction(data);assert old and old.mnemonic.removeprefix('lock ')=='xadd'
    prefix=[];k=0
    while data[k] in PREFIXES:prefix.append(data[k]);k+=1
    assert data[k:k+2] in [b'\x0f\xc0',b'\x0f\xc1']
    width=old.operands[0].size;opcode=0x00 if width==1 else 0x01;mr=data[k+2];mod=mr>>6;sib=None
    if mod!=3 and old.addr_size==4 and mr&7==4:sib=data[k+3]
    disp=data[old.disp_offset:old.disp_offset+old.disp_size] if old.disp_size else b''
    variants=ea_variants(mr,sib,disp,old.addr_size) if mod!=3 else {(mr,None,b'')};rows=[]
    for rm,sb,ds in variants:
        body=bytes([opcode,rm])+(b'' if sb is None else bytes([sb]))+ds
        choices=[(bytes(prefix)+body,False)]
        if allow_segment_prefix and not any(x in SEGMENTS.values() for x in prefix):
            seg=ea_key(old)[2] if ea_key(old) else 'ds';choices.append((bytes([SEGMENTS[seg]])+bytes(prefix)+body,True))
        for b,redundant in choices:
            if len(b)>15:continue
            new=instruction(b)
            if not new or new.size!=len(b) or new.mnemonic.removeprefix('lock ')!='add':continue
            if ea_key(new)!=ea_key(old):continue
            if new.operands[-1].type!=X86_OP_REG or new.operands[-1].reg!=old.operands[-1].reg:continue
            if old.operands[0].type==X86_OP_REG and new.operands[0].reg!=old.operands[0].reg:continue
            assert bool(0xf0 in prefix)==new.mnemonic.startswith('lock ')
            rows.append(dict(bytes=b.hex(),size=len(b),asm=new.mnemonic+' '+new.op_str,ea_key=ea_key(new),
                explicit_zero_displacement=bool(new.disp_size and new.disp==0),sib=sb is not None,
                added_redundant_segment_prefix=redundant,
                old_disp_offset=old.disp_offset,old_disp_size=old.disp_size,new_disp_offset=new.disp_offset,new_disp_size=new.disp_size,
                cycles_core_386=2 if mod==3 else 7,decode_cost_measured=False))
    return sorted({r['bytes']:r for r in rows}.values(),key=lambda r:(r['added_redundant_segment_prefix'],r['size'],r['bytes']))


def alu_variants(data,allow_segment_prefix=False):
    """Equivalent EA/opcode/immediate forms, excluding semantic simplification."""
    old=instruction(data)
    if not old or old.size!=len(data):return []
    m=old.mnemonic.removeprefix('lock ');allowed=['lea','add','sub','inc','dec','and','or','xor','not','neg','xchg']
    if m not in allowed:return []
    k=0
    while data[k] in PREFIXES:k+=1
    prefix=data[:k];opcode=data[k];out={data}
    if old.modrm_offset:
        mr=data[old.modrm_offset];mod=mr>>6;sb=None
        if mod!=3 and old.addr_size==4 and mr&7==4:sb=data[old.modrm_offset+1]
        ds=data[old.disp_offset:old.disp_offset+old.disp_size] if old.disp_size else b''
        imm=data[old.imm_offset:old.imm_offset+old.imm_size] if old.imm_size else b''
        for rm,sib,disp in ea_variants(mr,sb,ds,old.addr_size) if mod!=3 else {(mr,None,b'')}:
            out.add(prefix+bytes([opcode,rm])+(b'' if sib is None else bytes([sib]))+disp+imm)
        if mod==3 and opcode in [0x00,0x01,0x02,0x03,0x08,0x09,0x0a,0x0b,0x20,0x21,0x22,0x23,0x28,0x29,0x2a,0x2b,0x30,0x31,0x32,0x33]:
            flipped=(mr&0xc0)|((mr&7)<<3)|((mr>>3)&7);out.add(prefix+bytes([opcode^2,flipped]))
        if mod==3 and opcode==0x87 and (mr&7==0 or (mr>>3)&7==0):out.add(prefix+bytes([0x90+((mr>>3)&7 if mr&7==0 else mr&7)]))
        if opcode in [0x80,0x81,0x83] and old.operands[-1].type==X86_OP_IMM:
            width=old.operands[0].size;v=old.operands[-1].imm&((1<<(width*8))-1);signed=v-(1<<(width*8)) if v>>(width*8-1) else v
            pre=data[:old.imm_offset]
            if opcode==0x83:out.add(prefix+bytes([0x81])+data[k+1:old.imm_offset]+v.to_bytes(width,'little'))
            if opcode==0x81 and -128<=signed<=127:out.add(prefix+bytes([0x83])+data[k+1:old.imm_offset]+bytes([signed&255]))
            if mod==3 and mr&7==0:
                acc={0:'add',1:'or',4:'and',5:'sub',6:'xor'}.get((mr>>3)&7)
                if acc==m:out.add(prefix+bytes([{ 'add':0x05,'or':0x0d,'and':0x25,'sub':0x2d,'xor':0x35}[m]-(1 if width==1 else 0)])+v.to_bytes(width,'little'))
        if opcode==0xff and mod==3 and (mr>>3)&7 in [0,1]:out.add(prefix+bytes([(0x40 if (mr>>3)&7==0 else 0x48)+(mr&7)]))
    if 0x40<=opcode<=0x4f:out.add(prefix+bytes([0xff,0xc0+((opcode>>3)&1)*8+(opcode&7)]))
    if 0x90<=opcode<=0x97 and m=='xchg':out.add(prefix+bytes([0x87,0xc0+((opcode&7)<<3)]))
    if opcode in [0x04,0x0c,0x24,0x2c,0x34,0x05,0x0d,0x25,0x2d,0x35]:out.add(prefix+bytes([0x80 if opcode&1==0 else 0x81,0xc0+{'add':0,'or':8,'and':32,'sub':40,'xor':48}[m]])+data[k+1:])
    if allow_segment_prefix and not any(x in SEGMENTS.values() for x in prefix):
        seg=ea_key(old)[2] if ea_key(old) else 'ds';out|={bytes([SEGMENTS[seg]])+b for b in list(out)}
    rows=[]
    def operand_key(i):
        return [(o.type,i.reg_name(o.reg) if o.type==X86_OP_REG else o.imm&((1<<(o.size*8))-1) if o.type==X86_OP_IMM else ea_key(i),o.size) for o in i.operands]
    for b in out:
        if len(b)>15:continue
        new=instruction(b)
        if not new or new.size!=len(b) or new.mnemonic!=old.mnemonic:continue
        if ea_key(new)!=ea_key(old):continue
        # XCHG's register operands commute, other destination/source roles do not.
        a,z=operand_key(old),operand_key(new)
        if a!=z and not (m=='xchg' and a==list(reversed(z))):continue
        rows.append(dict(bytes=b.hex(),size=len(b),asm=new.mnemonic+' '+new.op_str,ea_key=ea_key(new),
                         old_disp_offset=old.disp_offset,old_disp_size=old.disp_size,new_disp_offset=new.disp_offset,new_disp_size=new.disp_size,
                         added_redundant_segment_prefix=len(b)>0 and b[0] in SEGMENTS.values() and not prefix[:1] in [bytes([x]) for x in SEGMENTS.values()],decode_cost_measured=False))
    return sorted(rows,key=lambda r:(r['added_redundant_segment_prefix'],r['size'],r['bytes']))


if __name__=='__main__':
    for raw in ['f00fc106','f00fc1448b00','f0670fc14200','f00fc10540308000']:
        print(raw,[(r['bytes'],r['asm']) for r in xadd_to_add(bytes.fromhex(raw)) if r['size']==len(bytes.fromhex(raw))])
