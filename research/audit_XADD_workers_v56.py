"""Actual three bare K32 XADD assistant workers, not a new optimization.

Disk/RAM source binding; complete normal worker state to common trap return;
independent byte oracle. Does not certify guard paths, IRET or faults.
"""
from v56_common import *
import symbolic_try_worker_v56 as e
from audit_runtime_interlocked_v55 import Resident
from prove_compare64_regions_v55 import Regions,region_load,region_store
from prove_native_contracts_v55 import oracle_arithmetic_flags as arithmetic
from qualify_scalar_workers_v56 import arithmetic as concrete_arithmetic
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3,random

WORKERS=[('Increment',0x511a,0xeb61a,0xeb739,0xeb761),
         ('Decrement',0x512e,0xeb761,0xeb880,0xeb8a8),
         ('ExchangeAdd',0x5169,0xebb44,0xebc63,0xebc8b)]


def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    k32=pe((REF/'sources/kernel32.dll').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    sources=[]
    for folder in [ROOT/'performance-v55/selected-route-steady386-r2/reports/run',OUT/'sync-desktop386-r2/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
        cap=Resident.__new__(Resident);cap.data=ram.read_bytes();windows=[]
        for name,pc,guard,worker,end in WORKERS:
            code=image.get_data(guard,end-guard);assert cap.read(base+guard,len(code))==code
            users=[]
            for r in meta['all_process_modules']:
                if r['module'].lower()!='kernel32.dll':continue
                raw=k32.get_data(pc-1,4)
                try:actual=cap.read(r['base']+pc-1,4,r['CR3'])
                except(ValueError,struct.error):continue
                assert actual==raw and raw==bytes.fromhex('900fc101')
                users.append(dict(process=r['process'],CR3=r['CR3'],loaded_base=r['base'],bytes=actual.hex()))
            assert users
            windows.append(dict(name=name,user_RVA=pc,guard_RVA=guard,worker_RVA=worker,end_RVA=end,
                kernel_disk_RAM_sha256=hashlib.sha256(code).hexdigest(),kernel_disk_RAM_equal=True,user_bindings=users,
                worker_instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(image.get_data(worker,end-worker),worker)]))
        sources.append(dict(RAM_sha256=sha(ram),folder=str(folder.relative_to(ROOT)),windows=windows))
    emit('XADD/actual-worker-source-binding.json',dict(sources=sources,kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),K32_sha256=sha(REF/'sources/kernel32.dll'),
        native_K32_operation_assisted_by_existing_adaptation=True,UP_NOP_before_bare_XADD_distinguished_from_available_LOCK_entry=True,
        conditional_user_dispatch_same_prefix_as_Try=True,worker_dynamic_counts_not_directly_probed=True,no_patch_or_admission=True))
    s=e.State('XaddWorker');frame=s.r['ebp'];s.r['esp']=frame;target=s.r['edi']
    old=z3.BitVec('XaddWorker_old',32);delta=z3.BitVec('XaddWorker_delta',32);saved=z3.BitVec('XaddWorker_saved_user_flags',32)
    s.memory=Regions([('trap',frame,-4,0x7c),('target',target,0,4)])
    for a,v in [(target,old),(frame+0x44,delta),(frame+0x70,saved)]:s.memory=region_store(s.memory,a,v,4)
    pre=z3.And(e.valid_flags(s),(s.flags&0x600)==0,z3.UGE(frame,0x80010000),z3.ULE(frame,0xfffe0000),(frame&3)==0,
        z3.UGE(target,0x10000),z3.ULE(target,0x7ffefffc),(target&3)==0,e.disjoint(frame-4,0x80,target,4))
    points=[frame+e.bv(j)for j in range(-4,0x7c)]+[target+e.bv(j)for j in range(4)]
    inject=prove('XADD-worker-address-injectivity',pre,z3.Not(z3.Distinct(*points)))
    assert inject['accepted'];proofs=[]
    for name,pc,guard,worker,end in WORKERS:
        initial=s.fork();pc=e.bv(0x77f00000+pc);initial.memory=region_store(initial.memory,frame+0x68,pc,4)
        before_load,before_store=e.load,e.store
        try:e.load,e.store=region_load,region_store;paths,decoded=e.execute(image,worker,initial)
        finally:e.load,e.store=before_load,before_store
        assert len(paths)==1;out=paths[0];assert out.continuation_pc==0x3f844
        af=arithmetic(old,delta);expected=dict(initial.r);expected.update(eax=old,edx=old+delta,ecx=af)
        flags=(initial.flags&e.bv(~0x8d5))|arithmetic(pc,e.bv(3))
        spec=region_store(initial.memory,target,old+delta,4)
        for a,v in [(frame+0x44,old),(frame+0x68,pc+3),(frame+0x70,(saved&e.bv(~0x8d5))|af),(frame-4,(initial.flags&e.bv(~0x8d5))|af)]:spec=region_store(spec,a,v,4)
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=flags,*[out.memory.cells[k]!=spec.cells[k]for k in initial.memory.cells])
        proof=prove('K32-'+name+'-XADD-actual-worker-normal',z3.And(pre,out.condition),bad)
        assert proof['accepted'];proofs.append(dict(name=name,proof=proof))
    emit('XADD/actual-worker-normal-contract.json',dict(address_injectivity=inject,workers=proofs,
        source_binding_sha256=sha(OUT/'XADD/actual-worker-source-binding.json'),actual_ESP_equals_EBP=True,
        all_GPR_defined_live_FLAGS_full_trap_scratch_and_target=True,saved_user_nonarithmetic_flag_images_preserved=True,
        EAX_old_target_sum_EIP_plus3=True,one_target_read_one_write=True,
        source_register_EAX_delta_from_trap44_not_native_INC_or_DEC_flags=True,
        fetch_write_guards_COW_fault_common_return_IRET_NMI_DMA_MP_debug_lifetime_open=True,no_system_admission=True))
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(image.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,image.get_memory_mapped_image())
    page=0x90000000;frame=page+0x800;target=0x400000
    for a in [page,target]:u.mem_map(a,4096)
    regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in e.REGS};rng=random.Random(0x56add386);events=[];rows=[]
    def hook(uc,access,address,size,value,user):
        if address==target:events.append((access,size))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook)
    def write(a,v):u.mem_write(a,struct.pack('<I',v&0xffffffff))
    for name,pc,guard,worker,end in WORKERS:
        pc+=0x77f00000
        for n in range(256):
            state={k:rng.getrandbits(32)for k in e.REGS};state.update(esp=frame,ebp=frame,edi=target)
            old=[0,1,0x7fffffff,0x80000000,0xffffffff][n%5]if n<128 else rng.getrandbits(32)
            delta=1 if name=='Increment'else 0xffffffff if name=='Decrement'else rng.getrandbits(32)
            live=2|(rng.getrandbits(12)&0x8d5);saved=rng.getrandbits(32)
            u.mem_write(page,b'\xa5'*4096);write(target,old)
            for off,v in [(0x44,delta),(0x68,pc),(0x70,saved)]:write(frame+off,v)
            expect=bytearray(u.mem_read(page,4096))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,live);events.clear();u.emu_start(base+worker,base+0x3f844,count=50)
            af=concrete_arithmetic(old,delta);expected=dict(state);expected.update(eax=old,edx=(old+delta)&0xffffffff,ecx=af)
            assert u.reg_read(U.UC_X86_REG_EIP)==base+0x3f844
            assert all(u.reg_read(regs[k])==expected[k]for k in e.REGS)
            assert u.reg_read(U.UC_X86_REG_EFLAGS)==((live&~0x8d5)|concrete_arithmetic(pc,3))
            assert bytes(u.mem_read(target,4))==struct.pack('<I',(old+delta)&0xffffffff)
            for off,v in [(0x44,old),(0x68,pc+3),(0x70,(saved&~0x8d5)|af),(-4,(live&~0x8d5)|af)]:struct.pack_into('<I',expect,0x800+off,v)
            assert bytes(u.mem_read(page,4096))==bytes(expect)
            assert events==[(16,4),(UC_MEM_WRITE,4)],events
        rows.append(dict(name=name,cases=256,source_register_delta=1 if name=='Increment'else-1 if name=='Decrement'else'arbitrary'))
    emit('XADD/actual-worker-independent-byte-oracle.json',dict(cases=768,rows=rows,seed=0x56add386,
        full_GPR_FLAGS_trap_scratch_page_target_events=True,contract_sha256=sha(OUT/'XADD/actual-worker-normal-contract.json'),
        not_guard_or_native_CPU_fault_test=True,no_system_patch_or_admission=True))
    print('Three actual K32 XADD workers: normal full-frame contracts and768 new byte cases passed; guards/faults/IRET not certified',flush=True)


if __name__=='__main__':main()
