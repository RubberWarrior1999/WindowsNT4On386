from v43_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3 as z

def main():
    fs=FAT16(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img')
    try:kraw=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL');nraw=fs.content('/WINNT/SYSTEM32/NTDLL.DLL')
    finally:fs.close()
    k=fast_pe(kraw);n=fast_pe(nraw);ke={e.name.decode():e.address for e in k.DIRECTORY_ENTRY_EXPORT.symbols if e.name};ne={e.name.decode():e.address for e in n.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    md=Cs(CS_ARCH_X86,CS_MODE_32);rows=[]
    slots={s.name.decode():s.address for d in k.DIRECTORY_ENTRY_IMPORT for s in d.imports if s.name}
    for public,native,site,delta in [('HeapLock','RtlLockHeap',0x5440,1),('HeapUnlock','RtlUnlockHeap',0x54a9,-1)]:
        start=ke[public];ins=[]
        for at,size,op,args in md.disasm_lite(k.get_data(start,96),start):
            ins.append(dict(rva=at,asm=op+' '+args,bytes=k.get_data(at,size).hex()))
            if op=='ret':break
        has_call=any(x['asm']==f'call dword ptr [{hex(slots[native])}]' for x in ins)
        projects=any(x['asm']=='movzx eax, al' for x in ins)
        m=z.BitVec('old_heap_count',32);old=z.Concat(z.Extract(31,8,m+delta),z.BitVecVal(1,8));new=z.BitVecVal(1 if delta==1 else 0xffffff01,32)
        solver=z.Solver();solver.add(z.ZeroExt(24,z.Extract(7,0,old))!=z.ZeroExt(24,z.Extract(7,0,new)));answer=solver.check();assert answer==z.unsat
        put(OUT/('smt/'+native+'-AL-consumer.smt2'),solver.to_smt2().encode())
        rows.append(dict(public_consumer=public,public_rva=start,native_function=native,native_entry_rva=ne[native],atomic_rva=site,consumer_instructions=ins,
           imported_native_slot=slots[native]-k.OPTIONAL_HEADER.ImageBase,import_call_seen=has_call,AL_zero_extension_seen=projects,
           result=str(answer),contract='full EAX equal AFTER known caller zero-extends AL; not at callee return',
           other_consumers_and_external_callers='UNRESOLVED',memory_fault_contract='UNRESOLVED',promoted=False))
    emit('heap-consumer-proof.json',dict(kernel32_sha256=hashlib.sha256(kraw).hexdigest(),ntdll_sha256=hashlib.sha256(nraw).hexdigest(),rows=rows,API_width_not_inferred_from_modern_Windows=True))
    print([(r['public_consumer'],r['import_call_seen'],r['AL_zero_extension_seen']) for r in rows],flush=True)

if __name__=='__main__':main()
