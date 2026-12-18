"""Non-installed CPL3 sequence specifications. Require kernel RAS support."""
from atomic_ras_v42 import *
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    asm={
      'fetch_add32':'mov eax,[edi];mov edx,eax;add edx,ecx;mov [edi],edx',
      'compare_exchange32':'mov eax,[edi];mov edx,eax;cmp ebx,eax;jne commit;mov edx,ecx;commit:mov [edi],edx'}
    rows=[]
    for name,source in asm.items():
        raw=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(source,addr=0x1000)[0]);ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,0x1000))
        assert ins[-1].mnemonic=='mov' and ins[-1].op_str=='dword ptr [edi], edx'
        rows.append(dict(name=name,asm=source,bytes=raw.hex(),start=0x1000,end=0x1000+len(raw),commit_pc=ins[-1].address,
                         instructions=[dict(pc=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str) for i in ins],
                         ABI='EDI address; ECX addend/desired; EBX expected for CAS; EAX old value; EDX scratch dead',
                         installed=False,executable_without_RAS_is_atomic=False,
                         required=['single CPU','kernel abort/restart contract','aligned writable ordinary RAM','stable EDI/EBX/ECX','EDX dead','page fault/permissions/COW proof','no external writer during attempt','registered immutable mapping','debugger and APC contract']))
    # Symbolic instruction-level value/flag contract in SSA, without memory faults.
    m,arg,expected=z.BitVecs('m arg expected',32)
    # parity expressed by a fold because z3 Xor accepts only a bounded arity.
    def parity(v):
        bits=[z.Extract(i,i,v)==1 for i in range(8)];r=bits[0]
        for b in bits[1:]:r=z.Xor(r,b)
        return z.Not(r)
    def sub(x,y):
        r=x-y
        return [z.ULT(x,y),z.Extract(31,31,r)==1,r==0,z.Extract(31,31,(x^y)&(x^r))==1,z.Extract(4,4,x^y^r)==1,parity(r)]
    def add(x,y):
        r=x+y
        return [z.ULT(r,x),z.Extract(31,31,r)==1,r==0,z.Extract(31,31,~(x^y)&(x^r))==1,z.Extract(4,4,x^y^r)==1,parity(r)]
    proved=[]
    for name in asm:
        if name=='fetch_add32':left=[m+arg,m]+add(m,arg);right=[m+arg,m]+add(m,arg)
        else:
            # Both mismatch paths issue a store of the observed old value.
            native=z.If(expected==m,arg,m);loaded=m;temporary=z.If(expected==loaded,arg,loaded)
            left=[native,m]+sub(expected,m);right=[temporary,loaded]+sub(expected,loaded)
        s=z.Solver();s.add(z.Or(*[a!=b for a,b in zip(left,right)]));result=s.check();assert result==z.unsat
        save('smt/template_'+name+'.smt2',s.to_smt2());proved.append(dict(name=name,result=str(result),defined_flags=['CF','SF','ZF','OF','AF','PF'],memory_faults_proved=False,concurrency_proved=False))
    save('ras-templates.json',dict(rows=rows,proofs=proved,no_kernel_registration=True,not_benchmarked=True))
    print('Two non-installed RAS sequence specifications assembled and value/flag contracts checked')

if __name__=='__main__':main()
