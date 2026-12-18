from v43_common import *
import z3 as z
from keystone import Ks,KS_ARCH_X86,KS_MODE_32

def main():
    rows=[];ks=Ks(KS_ARCH_X86,KS_MODE_32)
    cases=[('eax','ecx',32),('ecx','eax',32),('ax','cx',16),('al','ah',8),('al','cl',8),('eax','eax',32)]
    aliases={'eax':('eax',0,32),'ecx':('ecx',0,32),'ax':('eax',0,16),'cx':('ecx',0,16),'al':('eax',0,8),'ah':('eax',8,8),'cl':('ecx',0,8)}
    for left,right,width in cases:
        inputs={n:z.BitVec(n,32) for n in ['eax','ebx','ecx','edx','esi','edi','ebp','esp']}
        def get(state,name):
            root,offset,w=aliases[name];return z.Extract(offset+w-1,offset,state[root])
        def putreg(state,name,value):
            root,offset,w=aliases[name];mask=((1<<w)-1)<<offset;wide=z.ZeroExt(32-w,value) if w<32 else value
            state[root]=(state[root]&z.BitVecVal(~mask&0xffffffff,32))|(wide<<offset)
        def flags(a,b):
            r=a+b;p=z.Extract(0,0,r)==1
            for i in range(1,8):p=z.Xor(p,z.Extract(i,i,r)==1)
            return [z.ULT(r,a),r==0,z.Extract(width-1,width-1,r)==1,z.Not(p),z.Extract(4,4,a^b^r)==1,z.Extract(width-1,width-1,~(a^b)&(a^r))==1]
        old=dict(inputs);a=get(old,left);b=get(old,right);value=a+b;f0=flags(a,b);putreg(old,right,a);putreg(old,left,value)
        new=dict(inputs)
        if left!=right:
            x=get(new,left);y=get(new,right);putreg(new,right,x);putreg(new,left,y)
        x=get(new,left);y=get(new,right);f1=flags(x,y);putreg(new,left,x+y)
        solver=z.Solver();solver.add(z.Or(*[old[k]!=new[k] for k in inputs],*[a!=b for a,b in zip(f0,f1)]));answer=solver.check();assert answer==z.unsat
        original=bytes(ks.asm(f'xadd {left},{right}')[0]);alternative=bytes(ks.asm(('' if left==right else f'xchg {left},{right};')+f'add {left},{right}')[0])
        name=f'{left}-{right}';put(OUT/('smt/register-XADD-'+name+'.smt2'),solver.to_smt2().encode())
        rows.append(dict(operands=[left,right],width=width,original=original.hex(),alternative=alternative.hex(),original_size=len(original),new_size=len(alternative),
           result=str(answer),full_GPRs_including_partial_embedding=True,defined_arithmetic_flags=True,nonarithmetic_flags='preserved by each modeled instruction',
           memory_or_concurrency_change=False,code_boundary_and_exception_contract='pending per real site',promoted=False))
    emit('register-atomic-proofs.json',dict(rows=rows,solver=z.get_version_string(),ISA_semantic_model=True,binary_decoder_verified=False,new_real_register_sites_confirmed=0))
    print('Full register/flag SSA proofs',len(rows),'including AL/AH and same-register alias',flush=True)

if __name__=='__main__':main()
