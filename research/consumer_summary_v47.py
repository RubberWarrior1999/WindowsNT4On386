"""A real consumer's normal behavior can differ from its API's return contract."""
from v47_common import *
from audit_increment_v17 import Flow
from prove_components_v44 import addflags
from kernel_386_v14 import assemble
import z3 as z
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM

def decoded_normal_proof(old,new,at):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    names=['eax','ebx','ecx','edx','esi','edi','ebp','esp'];initial={n:z.BitVec('initial_'+n,32)for n in names}
    obj,ret,x,y=z.BitVecs('object return_PC linearized_old subsequent_shared_load',32)
    E=initial['esp'];operand=obj+12;mem=z.Array('entry_memory',z.BitVecSort(32),z.BitVecSort(32))
    mem=z.Store(z.Store(z.Store(mem,E,ret),E+4,obj),operand,x)
    pre=z.And(z.UGE(E,0x10000),z.ULE(E,0x7ffff000),z.UGE(obj,0x10000),z.ULE(obj,0x7fff0000),obj&3==0,E&3==0,
        z.Or(z.ULT(operand+3,E-16),z.UGT(operand,E+8)))
    def execute(code):
        regs=dict(initial);m=mem;f=None;event=None;pc=None
        def address(o):return z.BitVecVal(o.mem.disp&0xffffffff,32)+(regs[md.reg_name(o.mem.base)]if o.mem.base else 0)+(regs[md.reg_name(o.mem.index)]*o.mem.scale if o.mem.index else 0)
        def value(o):return regs[md.reg_name(o.reg)]if o.type==X86_OP_REG else z.BitVecVal(o.imm&0xffffffff,32)if o.type==X86_OP_IMM else z.Select(m,address(o))
        for i in md.disasm(code,at):
            op=i.mnemonic.split()[-1];a=i.operands
            if op=='push':
                v=value(a[0]);regs['esp']-=4;m=z.Store(m,regs['esp'],v)
            elif op=='pop':regs[md.reg_name(a[0].reg)]=z.Select(m,regs['esp']);regs['esp']+=4
            elif op=='mov':
                # Exactly the same post-atomic interference point in both
                # complete consumers; no claim that the reload is atomic RMW.
                if a[0].type==X86_OP_REG and md.reg_name(a[0].reg)=='eax' and a[1].type==X86_OP_MEM:
                    m=z.Store(m,operand,y)
                regs[md.reg_name(a[0].reg)]=value(a[1])
            elif op=='add':
                before=value(a[0]);d=value(a[1]);v=before+d;f=addflags(before,d)
                if a[0].type==X86_OP_REG:regs[md.reg_name(a[0].reg)]=v
                else:m=z.Store(m,address(a[0]),v);event=(address(a[0]),before,v)
            elif op=='call':
                assert a[0].type==X86_OP_MEM and a[0].mem.disp==0x77cbf3d0
                p=z.Select(m,regs['esp']);before=z.Select(m,p);v=before+1;m=z.Store(m,p,v);event=(p,before,v)
                regs['eax']=v;regs['ecx']=p;regs['esp']+=4;f=addflags(before,z.BitVecVal(1,32))
            elif op=='ret':pc=z.Select(m,regs['esp']);regs['esp']+=4+a[0].imm
            else:raise ValueError(i.mnemonic+' '+i.op_str)
        assert event is not None and f is not None and pc is not None
        return regs,m,f,event,pc
    a,am,af,ae,ap=execute(old);b,bm,bf,be,bp=execute(new);s=z.Solver();s.add(pre)
    assert s.check()==z.sat
    # Dead outgoing stack slots are deliberately outside the caller's live
    # observation domain; they are still a debugger/fault-contract obligation.
    s.add(z.Or(*[a[n]!=b[n]for n in names],*[u!=v for u,v in zip(af,bf)],*[u!=v for u,v in zip(ae,be)],ap!=bp,
        z.Select(am,operand)!=z.Select(bm,operand),z.Select(am,E+4)!=z.Select(bm,E+4)))
    assert s.check()==z.unsat
    return s

def main():
    path=REF/'consumer-images/shell32.dll';raw=path.read_bytes();p=pe(raw);flow=Flow(p)
    at=0x28fc;end=0x2911;old=p.get_data(at,end-at)
    assert old.hex()=='568b74240883c60c56ff15d0f3cb778b065ec20400'
    compact=assemble('push esi;mov esi,[esp+8];add esi,12;mov ecx,esi;lock add dword ptr [esi],1;mov eax,[esi];pop esi;ret 4;',at)
    exact=assemble('push esi;mov esi,[esp+8];add esi,12;mov ecx,esi;.byte 0xf0,0x83,0x46,0,1;mov eax,[esi];pop esi;ret 4;',at)
    assert len(compact)==len(old)-1 and len(exact)==len(old)
    x,y=z.BitVecs('linearized_old later_shared_value',32)
    # Both complete consumer paths reload the operand after the atomic step.
    # The reload may observe another writer; returning x+1 is NOT substituted.
    s=decoded_normal_proof(old,compact,at)
    q=OUT/'SMT-contracts/shell32-decoded-normal-compact.smt2';put(q,s.to_smt2().encode())
    es=decoded_normal_proof(old,exact,at);eq=OUT/'SMT-contracts/shell32-decoded-normal-exact.smt2';put(eq,es.to_smt2().encode())
    wrong=z.Solver();wrong.add(y!=x+1);assert wrong.check()==z.sat
    nq=OUT/'SMT-contracts/shell32-reload-is-not-atomic-return-r2.smt2';put(nq,wrong.to_smt2().encode())
    fixes=[f for f in flow.fixes if at<=f<end]
    emit('consumer-specialization-study-r2.json',dict(module='shell32.dll',source_sha256=sha(path),entry_rva=at,end_rva=end,
        old=old.hex(),compact=compact.hex(),exact=exact.hex(),normal_summary=dict(operand='object+12',atomic_update='DWORD increment',return_value='subsequent shared load, not necessarily this call atomic new value',ECX='operand',EDX_and_nonvolatile_registers='preserved',flags='ADD(old_at_linearization,1)'),
        proof=dict(path=str(q),sha256=sha(q),result='unsat',kind='decoded normal consumer paths, conditional on existing API summary and disjoint live-object contract; dead outgoing stack residuals excluded'),
        exact_proof=dict(path=str(eq),sha256=sha(eq),result='unsat'),
        rejected_atomic_return_summary=dict(path=str(nq),sha256=sha(nq),result='sat',model=str(wrong.model())),
        incoming_direct_interior=[(a,t)for a,t in flow.edges if at<t<end],incoming_relocated_interior=[(a,t)for a,t in flow.pointers.items()if at<t<end],
        old_relocations=fixes,old_IAT_relocation_must_be_removed_before_any_patch=True,
        ownership_lifetime_alignment_RW_and_code_observer_contract_closed=False,
        hardware_fault_PC_and_exception_contract_closed=False,physical_and_virtual_operand_identity_observed=False,
        potential_bytes=1,certified_bytes=0,assigned_bytes=0,reused_bytes=0,
        installed_in_original_or_private_DLL=False,fully_certified_consumer_specialization=False))
    emit('deferred-and-guarded-work.json',dict(
        stability=dict(reference=V45.joinpath('stability-result.json').as_posix(),reference_sha256=sha(V45/'stability-result.json'),guest_ms=3600168,paint_count=3306,verified_NTFS_operations=3303,VB50=256,VB60=256,
            variant_longrun_started=False,reason='new variant still has fault/debug contract differences; no sufficiently certified export variant',
            write_flush_close_and_host_read_does_not_certify_guest_restart_durability=True,
            future_protocol=['clone accepted reference and candidate independently','same user and applications','nonces and file checksums before shutdown','OS shutdown protocol','fresh boot and verify persisted files and metadata before overwrite']),
        RAS=dict(priority='complementary; existing CAS helper first',scheduler_modified=False,new_RAS_implementation=False,
            CMPXCHG8B_handler_weakened=False,no_split_publication_or_ABA_elision=True,
            still_open=['context switches/APC/NtContinue','permissions/COW/unmap lifetime','all recovery exits','NMI/DMA/external writers','measured costs']),
        Windows95=dict(executed=False,downloaded=False,media_availability_rechecked=False,benchmark_claims=0,
            hardware=dict(CPU='Am386 DX-40 + 387',RAM_MiB=32,video='same VGA/resolution/colour',IDE='same physical disk model and geometry; not ramdisk timings',filesystem='equivalent FAT16 for common workload; NTFS separate'),
            compatible_workloads=['ANSI Win32 memory copy and sort with checked outputs','off-screen GDI/text and responsive visible window','file write/flush/read/rename with checksums','same compatible Win32/VB application versions','NTVDM text and graphics only when same workload exists'],
            measurements=['at least five balanced independent cold boots','cold/warm launches separate','PIT/QPC source/frequency/resolution checked per OS','PIT rollover bounded','host elapsed time separate','RAM/page faults/desktop responsiveness','functional outputs and post-reboot data integrity'],
            chronology='deferred by user; continue NT4 independently')))
    print('Consumer return semantics and compact/exact candidates recorded without promotion',flush=True)

if __name__=='__main__':main()
