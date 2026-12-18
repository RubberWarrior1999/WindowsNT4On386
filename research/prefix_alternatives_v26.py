"""Exact-length native-386 encodings; all proposals need full prefix proof."""
from prefix_model_v26 import *
from equivalent_encoding_v23 import alu_variants,PREFIXES
from keystone import Ks,KS_ARCH_X86,KS_MODE_16,KS_MODE_32,KsError
FULLID={r:n for n,r in enumerate(['eax','ecx','edx','ebx','esp','ebp','esi','edi'])}
WORDS=dict(zip(['eax','ecx','edx','ebx','esp','ebp','esi','edi'],['ax','cx','dx','bx','sp','bp','si','di']))

def assemble(body,mode):return bytes(Ks(KS_ARCH_X86,KS_MODE_32 if mode==32 else KS_MODE_16).asm(body,0)[0])

def alternatives(raw,mode=32,before=None):
    ins=instructions(raw,mode)
    if len(ins)!=1:return []
    i=ins[0];k=0
    while k<len(raw) and raw[k] in PREFIXES:k+=1
    pre=raw[:k]
    if pre.count(0x66)!=1 or pre.count(0x67)>1 or any(p in pre for p in [0xf0,0xf2,0xf3]):return []
    clean=pre.replace(b'\x66',b'');op=raw[k];out={};a=i.operands
    def add(code,rule):
        if len(code)!=len(raw) or code==raw:return
        try:new=instructions(code,mode)
        except ValueError:return
        if len(new)!=1 or 0x66 in bytes(new[0].prefix):return
        out.setdefault(code,dict(bytes=code.hex(),rule=rule,asm=text(new[0])))
    def asmadd(body,rule):
        try:add(assemble(body,mode),rule)
        except KsError:pass
    if op in [0x88,0x89,0x8a,0x8b] and len(a)==2 and a[0].type==X86_OP_REG and a[0].size in [1,2] and mode==32:
        dest=FAMILIES.get(i.reg_name(a[0].reg),(None,))[0]
        if dest:
            mr=raw[i.modrm_offset]
            if op in [0x88,0x89]:
                if mr>>6==3:mr=0xc0|(FULLID[dest]<<3)|((mr>>3)&7)
                else:mr=None
            else:mr=(mr&0xc7)|(FULLID[dest]<<3)
            if mr is not None:
                tail=raw[i.modrm_offset+1:]
                add(clean+bytes([15,0xb6 if a[0].size==1 else 0xb7,mr])+tail,'MOVZX same-width read, known upper bits')
                add(clean+bytes([15,0xbe if a[0].size==1 else 0xbf,mr])+tail,'MOVSX same-width read, justified sign extension')
    if op in [0xa0,0xa2]:
        add(clean+bytes([0x8a if op==0xa0 else 0x88,5 if i.addr_size==4 else 6])+raw[k+1:],'Ignored byte-size prefix: moffs to absolute ModR/M')
    if 0xb0<=op<=0xb7:add(clean+bytes([0xc6,0xc0+(op&7)])+raw[k+1:],'Ignored byte-size prefix: MOV imm8 alternate opcode')
    if 0x40<=op<=0x4f:add(clean+bytes([0xff,0xc0+((op>>3)&1)*8+(op&7)]),'INC/DEC full/default width, prove GPR and all flags')
    if 0x90<=op<=0x97:add(clean+bytes([0x87,0xc0+((op&7)<<3)]),'XCHG default width, prove upper halves')
    # Byte-size operations with ignored 66 can replace that byte by a legal
    # ModR/M/SIB displacement or immediate form, preserving memory semantics.
    if mode==32 and a and all(o.size==1 or o.type==X86_OP_IMM for o in a):
        for q in alu_variants(clean+raw[k:]):add(bytes.fromhex(q['bytes']),'Ignored byte prefix: equivalent ModR/M/SIB/immediate')
    if a and a[0].type==X86_OP_REG:
        fam=FAMILIES.get(i.reg_name(a[0].reg),(None,))[0];default=fam if mode==32 else WORDS.get(fam)
        if default and fam!='esp':
            if i.mnemonic=='xor' and len(a)==2 and a[1].type==X86_OP_REG and a[0].reg==a[1].reg:asmadd(f'and {default},0','Partial/full zeroing: preserve flags and upper bits')
            if i.mnemonic in ['and','or','test'] and len(a)==2 and a[1].type==X86_OP_REG and a[0].reg==a[1].reg:
                asmadd(f'or {default},0','Identity logical/test at default width, prove flags')
                asmadd(f'and {default},-1','Identity logical/test at default width, prove flags')
            if i.mnemonic in ['mov','movzx','movsx']:
                regs=[fam]
                if len(a)>1 and a[1].type==X86_OP_REG:regs.append(FAMILIES[i.reg_name(a[1].reg)][0])
                for src in set(regs):
                    source=src if mode==32 else WORDS[src]
                    try:base=assemble(f'lea {default},[{source}]',mode)
                    except KsError:continue
                    if mode==32:
                        for q in alu_variants(base):add(bytes.fromhex(q['bytes']),'LEA copy/identity, prove full registers')
                    else:add(base,'16-bit-default LEA copy, prove upper bits')
                if mode==16 and len(a)>1 and a[1].type==X86_OP_REG:
                    srcfull=FAMILIES[i.reg_name(a[1].reg)][0]
                    for byte in {'eax':'al','ebx':'bl','ecx':'cl','edx':'dl'}.get(srcfull,'').split():
                        asmadd(f'movzx {default},{byte}','Legacy 16-bit default zero extension, prove source range')
                        asmadd(f'movsx {default},{byte}','Legacy 16-bit default sign extension, prove source range')
            if before is not None and len(a)==2 and a[1].type==X86_OP_REG and i.mnemonic in ['and','or','xor','test','cmp','add','sub']:
                name=i.reg_name(a[1].reg);f,shift=FAMILIES[name];v=z.simplify(z.Extract(shift+a[1].size*8-1,shift,before[f]))
                if z.is_bv_value(v):asmadd(f'{i.mnemonic} {default},{v.as_long()}','Known register constant to exact immediate, prove flags')
            if i.mnemonic=='mov' and len(a)==2 and a[1].type==X86_OP_IMM and mode==32:
                val=a[1].imm
                if -128<=val<=127:asmadd(f'lea {fam},[{fam}+{fam}+{val}]','Immediate partial copy to LEA under real zeroing precondition')
    return list(out.values())
