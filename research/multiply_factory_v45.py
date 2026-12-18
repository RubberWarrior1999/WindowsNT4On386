"""Encoding-aware register assignment and copy propagation for chain programs."""
from v45_common import *
import synth_multiply_v45 as base,re
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True

def variants(k,dst='eax',src='ebx',width=32):
    k=((k+(1<<(width-1)))%(1<<width))-(1<<(width-1));out=set(base.programs(k,dst,src,width))
    for code in list(out):
        ins=list(md.disasm(code,0))
        if len(ins)<2 or ins[0].mnemonic!='mov':continue
        d,s=[x.strip()for x in ins[0].op_str.split(',')]
        if d!=dst or s!=src:continue
        q=ins[1]
        if q.mnemonic=='lea':
            left,right=q.op_str.split(',',1);wide=lambda r:{'ax':'eax','bx':'ebx','cx':'ecx','dx':'edx','si':'esi','di':'edi','bp':'ebp'}.get(r,r)
            right=re.sub(r'\b'+wide(dst)+r'\b',wide(src),right)
            try:out.add(base.engine.s.d.asm('lea '+left+','+right,0)+code[q.address+q.size:])
            except Exception:pass
        if q.mnemonic=='shl'and q.operands[1].imm<=3:
            try:out.add(base.engine.s.d.asm(f'lea {dst},[{src}*{1<<q.operands[1].imm}]',0)+code[q.address+q.size:])
            except Exception:pass
        if q.mnemonic=='add'and q.op_str==dst+', '+dst:
            try:out.add(base.engine.s.d.asm(f'lea {dst},[{src}+{src}]',0)+code[q.address+q.size:])
            except Exception:pass
    return sorted(out,key=lambda c:(len(c),c))

def rank(code):
    ins=list(md.disasm(code,0));return (sum(3 if i.mnemonic in ['shl','sal']else 2 for i in ins),len(code),len(ins))

def choose(k):
    candidates=variants(k);front=[]
    for c in candidates:
        score=rank(c)
        if not any(rank(a)[0]<=score[0]and len(a)<=len(c)and(rank(a)[0]<score[0]or len(a)<len(c))for a in candidates):front.append(c)
    return sorted(front,key=lambda c:(rank(c),c))
