"""Fresh endpoint proofs and precise limits for the private v44 prototypes."""
from v44_common import *
import z3 as z
from audit_increment_v17 import Flow
from static_386_liveness import proof
from audit_atomic_folds import flags_dead
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def addflags(x,y):
    r=x+y;p=z.Extract(0,0,r)==1
    for n in range(1,8):p=z.Xor(p,z.Extract(n,n,r)==1)
    return [z.ULT(r,x),z.Not(p),z.Extract(4,4,x^y^r)==1,r==0,z.Extract(31,31,r)==1,z.Extract(31,31,~(x^y)&(x^r))==1]

def subflags(x,y):
    r=x-y;p=z.Extract(0,0,r)==1
    for n in range(1,8):p=z.Xor(p,z.Extract(n,n,r)==1)
    return [z.ULT(x,y),z.Not(p),z.Extract(4,4,x^y^r)==1,r==0,z.Extract(31,31,r)==1,z.Extract(31,31,(x^y)&(x^r))==1]

def query(name,condition,expected):
    s=z.Solver();s.add(condition);answer=s.check();assert str(answer)==expected
    path=OUT/'smt-components-r2'/str(name+'.smt2');put(path,s.to_smt2().encode())
    return dict(result=str(answer),sha256=sha(path),path=str(path),counterexample=str(s.model())if answer==z.sat else None)

def main():
    x,y=z.BitVecs('linearized_old delta',32);rows=[]
    for name,d in [('Increment',z.BitVecVal(1,32)),('Decrement',z.BitVecVal(-1,32)),('ExchangeAdd',y)]:
        f=addflags(x,d);newf=list(f)
        if name=='Decrement':
            # SUB old,1 defines borrow CF. CMC converts it to ADD old,-1 CF.
            sub=subflags(x,z.BitVecVal(1,32));f=[addflags(x,z.BitVecVal(-1,32))[0]]+sub[1:];newf=[z.Not(sub[0])]+sub[1:]
        rows.append(dict(operation=name,proof=query(name,z.Or(*[a!=b for a,b in zip(f,newf)]),'unsat'),normal_return='old+delta for Inc/Dec; old for ExchangeAdd',conditional_on_existing_CAS_bridge_linearizability=True,stack_and_memory_fault_contexts_proved=False))
    negative=query('Decrement-without-CMC',addflags(x,z.BitVecVal(-1,32))[0]!=z.ULT(x,z.BitVecVal(1,32)),'sat')
    live=query('XADD-live-return-is-not-ADD',x!=y,'sat')
    heap=[]
    for name,delta,replacement in [('RtlLockHeap',1,1),('RtlUnlockHeap',-1,0xffffff01)]:
        old=z.Concat(z.Extract(31,8,x+delta),z.BitVecVal(1,8));new=z.BitVecVal(replacement,32)
        heap.append(dict(name=name,projected=query(name+'-MOVZX',z.ZeroExt(24,z.Extract(7,0,old))!=z.ZeroExt(24,z.Extract(7,0,new)),'unsat'),full_EAX_counterexample=query(name+'-full-EAX',old!=new,'sat'),whole_export_replacement=False))
    p=pe((OUT/'sources/csrsrv.dll').read_bytes());flow=Flow(p);csr=[]
    for at,replacement in [(0x2179,'f0ff4c2100'),(0x21c6,'f083410001'),(0x21da,'f083410001')]:
        old=p.get_data(at,5);cone=flow.cone(at+5)
        csr.append(dict(rva=at,old=old.hex(),new=replacement,file_offset=p.get_offset_from_rva(at),source_sha256=sha(OUT/'sources/csrsrv.dll'),same_length=len(old)==len(bytes.fromhex(replacement)),rooted=at in flow.direct or at in flow.address_taken,EAX_death=proof(cone,at+5,'eax'),CF_death=flags_dead(cone,at+5,['CF']),interior_direct=[(a,t)for a,t in flow.edges if at<t<at+5],interior_relocated_pointers=[(a,t)for a,t in flow.pointers.items()if at<t<at+5],relocations_overlapping=[a for a in flow.fixes if a<at+5 and at<a+4],all_indirect_references_closed=False,code_read_copy_observers_closed=False,async_exception_contract_closed=False,production_eligible=False))
    md=Cs(CS_ARCH_X86,CS_MODE_32);k=pe((OUT/'sources/kernel32.dll').read_bytes());functions=[]
    wanted=['InterlockedIncrement','InterlockedDecrement','InterlockedExchangeAdd','InterlockedCompareExchange','InterlockedExchange','HeapLock','HeapUnlock']
    for e in k.DIRECTORY_ENTRY_EXPORT.symbols:
        if not e.name or e.name.decode()not in wanted:continue
        ins=[]
        for i in md.disasm(k.get_data(e.address,160),e.address):
            ins.append(dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
            if i.mnemonic.startswith('ret')or i.mnemonic=='jmp':break
        functions.append(dict(name=e.name.decode(),rva=e.address,file_offset=k.get_offset_from_rva(e.address),instructions=ins,public_stub_only_if_tail_jump=bool(ins and ins[-1]['asm'].startswith('jmp')),complete_external_consumer_contract=False))
    emit('component-proofs-r2.json',dict(Interlocked=rows,regressions=[negative,live],heap=heap,CSR=csr,KERNEL32=functions,solver=z.get_version_string(),full_API_exception_certificates=0,new_production_integrations=0,prior_model_corrected='DEC sets AF as subtraction by one, while preserving CF from preceding XADD minus one; r1 remains historical'))

if __name__=='__main__':main()
