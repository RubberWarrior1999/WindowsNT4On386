"""Extend the existing positive-length theorem only to previously uncovered ULONG domains."""
from v55_common import *
from symbolic_native_v55 import *
from prove_native_contracts_v55 import common,query,copy_expected,register_violation

def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());proofs=[]
    previous=read(OUT/'native-contracts/MmSizeOfMdl-normal.json');assert previous['source_sha256']==sha(source)
    for label,domain in [('zero',lambda n:n==0),('high-ULONG',lambda n:z3.UGE(n,bv(0x80000000)))]:
        s=State('MdlSize_'+label);sp=s.r['esp'];va=z3.BitVec('MdlSize_'+label+'_VA',32);n=z3.BitVec('MdlSize_'+label+'_Length',32)
        s.memory=store(store(s.memory,sp+bv(4),va,4),sp+bv(8),n,4)
        pre=z3.And(common(s),domain(n));paths,_=execute(image,0x1fd52,s);assert len(paths)==1;out=paths[0]
        pages=z3.LShR(z3.ZeroExt(32,va&bv(4095))+z3.ZeroExt(32,n)+4095,12)
        size=z3.Extract(31,0,pages*4+28)
        result=z3.If(n==0,z3.If((va&bv(4095))==0,bv(0x40001c),bv(0x400020)),size)
        expected=copy_expected(s);expected.update(eax=result,ecx=(n-bv(1))&bv(4095),edx=z3.LShR(n-bv(1),12)<<2,esp=sp+bv(12))
        temp=(va&bv(4095))+((n-bv(1))&bv(4095));shifted=z3.LShR(temp,12)<<2
        flags=(s.flags&bv(~0x8d5))|z3.If((temp&bv(512))!=0,bv(1),bv(0))|z3.If(parity(shifted),bv(4),bv(0))|z3.If(shifted==0,bv(64),bv(0))
        violation=z3.Or(register_violation(out,expected),out.memory!=store(s.memory,sp-bv(4),s.r['esi'],4),
            (out.flags&bv(0xfffff7ef))!=(flags&bv(0xfffff7ef)),out.return_pc!=load(s.memory,sp,4))
        proof=query('MmSizeOfMdl-full-'+label,pre,violation);assert proof['accepted'];emit('MDL/MmSizeOfMdl-full-'+label+'.json',proof)
        proofs.append(dict(domain=label,proof=proof))
    emit('MDL/MmSizeOfMdl-full-ULONG-domain.json',dict(source_sha256=sha(source),entry=0x1fd52,
        reused_positive_1_to_7fffffff_sha256=sha(OUT/'native-contracts/MmSizeOfMdl-normal.json'),new_domains=proofs,
        covers_all_32bit_Length_values=True,all_GPR_defined_flags_return_and_memory_in_normal_domain=True,
        zero_return_is_4MiB_plus_28_or_32_not_naive_zero_page_formula=True,
        undefined_flags=['AF','OF'],positive_proof_not_replayed=True,
        CPU_fault_debug_or_allocation_success_not_inferred=True))
    print('MmSizeOfMdl full ULONG normal domain closed: original positive proof reused; zero and high32-bit lengths added, all GPR/defined flags/memory',flush=True)

if __name__=='__main__':main()
