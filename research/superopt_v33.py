"""Progressive v32 adapter: native copy propagation, hybrid products and masks.

Every proposal requires the full v32 Performance endpoint proof. No binary writer.
"""
from superopt_v32 import *
import hybrid_synthesis_v33 as H
DEST=ROOT/'superopt-v33'
MD=Cs(CS_ARCH_X86,CS_MODE_32);MD.detail=True

def proposals33(raw,mode=32):
    ins=instructions(raw,mode);out={}
    def add(code,why):
        if code and code!=raw:out.setdefault(code,why)
    for k,i in enumerate(ins):
        if i.mnemonic=='mov' and len(i.operands)==2 and all(o.type==X86_OP_REG for o in i.operands) and i.operands[0].size==i.operands[1].size and i.operands[0].size in [2,4]:
            d,src=[i.reg_name(o.reg) for o in i.operands]
            for j in range(k+1,min(k+13,len(ins))):
                t=ins[j];o=t.operands
                if t.mnemonic=='imul' and len(o)==3 and o[0].type==o[1].type==X86_OP_REG and o[2].type==X86_OP_IMM and t.reg_name(o[0].reg)==t.reg_name(o[1].reg)==d:
                    code=b''.join(bytes(x.bytes) for x in ins[:k])+b''.join(bytes(x.bytes) for x in ins[k+1:j])+assemble(f'imul {d},{src},{o[2].imm}',mode)+b''.join(bytes(x.bytes) for x in ins[j+1:])
                    add(code,'XP r2 MOV+IMUL copy propagation, full/partial register and all intermediate reads checked by SMT');break
                reads,writes=t.regs_access();rr={FAMILIES.get(t.reg_name(r),(None,))[0] for r in reads};ww={FAMILIES.get(t.reg_name(r),(None,))[0] for r in writes}
                if FAMILIES[d][0] in rr|ww or FAMILIES[src][0] in ww:break
        if k+1>=len(ins):continue
        j=ins[k+1]
        if i.mnemonic not in ['shl','sal','shr'] or j.mnemonic not in ['shl','sal','shr']:continue
        a,b=i.operands,j.operands
        if len(a)!=2 or len(b)!=2 or a[0].type!=b[0].type or a[0].type!=X86_OP_REG or a[1].type!=b[1].type or a[1].type!=X86_OP_IMM or a[0].reg!=b[0].reg:continue
        n=a[1].imm&31;width=a[0].size*8;name=i.reg_name(a[0].reg)
        left=i.mnemonic in ['shl','sal'];right=j.mnemonic=='shr'
        if n!=(b[1].imm&31) or not 0<n<width or left!=right:continue
        mask=(1<<(width-n))-1 if left else ((1<<width)-1)^((1<<n)-1);variants=[(name,mask)]
        low16={'eax':'ax','ebx':'bx','ecx':'cx','edx':'dx','esi':'si','edi':'di','ebp':'bp'}
        low8={'eax':'al','ax':'al','ebx':'bl','bx':'bl','ecx':'cl','cx':'cl','edx':'dl','dx':'dl'}
        if not left:
            if width==32 and n<=16 and name in low16:variants.append((low16[name],mask&65535))
            if n<=8 and name in low8:variants.append((low8[name],mask&255))
        elif width==16 and n<=8 and name in ['ax','bx','cx','dx']:variants.append((name[0]+'h',(mask>>8)&255))
        for dest,imm in variants:
            code=b''.join(bytes(x.bytes) for x in ins[:k])+assemble(f'and {dest},{imm}',mode)+b''.join(bytes(x.bytes) for x in ins[k+2:]);add(code,'XP r2 partial-register shift/mask; live flags and high bits require full-window SMT')
    if mode==32:
        for code,why in H.window_proposals(raw,mode,MD,GPRS,FAMILIES,time.monotonic()+10).items():add(code,why)
    return out

def synthesize33(raw,mode=32,incumbents=()):
    pure(raw,mode);out={};rejected=[]
    candidates=proposals33(raw,mode)
    for code in incumbents:candidates.setdefault(code,'retained-v32-incumbent')
    # Native copy folding is composed with the hybrid grammar, not dominated
    # by arithmetic estimates before native IMUL has even been considered.
    for parent,why in list(candidates.items()):
        if why.startswith('XP r2 MOV+IMUL'):
            for code,reason in proposals33(parent,mode).items():candidates.setdefault(code,why+'; '+reason)
    for code,why in candidates.items():
        p=proof(raw,code,mode);row=dict(new=code.hex(),asm=[i.mnemonic+' '+i.op_str for i in instructions(code,mode)],bytes=len(code),bytes_saved=len(raw)-len(code),proof=p,generator=why,installed=False)
        if p['proved']:out[code]=row
        else:rejected.append(row)
    return dict(old=raw.hex(),default_mode=mode,asm=[i.mnemonic+' '+i.op_str for i in instructions(raw,mode)],alternatives=list(out.values()),rejected=rejected,
        search_complete=False,bounded_hybrid_limits=H.LIMITS,installed=False)
