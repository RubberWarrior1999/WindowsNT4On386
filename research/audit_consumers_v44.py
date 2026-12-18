"""Current-image Interlocked/heap consumers, with individual register/flag use."""
from v44_common import *
from inspect_installed_boot import FAT16
from audit_increment_v17 import Flow
from static_386_liveness import proof
from audit_atomic_folds import flags_dead
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import collections

WANTED={'InterlockedIncrement','InterlockedDecrement','InterlockedExchangeAdd','InterlockedCompareExchange','InterlockedExchange','HeapLock','HeapUnlock','RtlLockHeap','RtlUnlockHeap'}

def main():
    fs=FAT16(LATEST/'disk-cas-lab.img');rows=[];images=[];cache={};md=Cs(CS_ARCH_X86,CS_MODE_32);direct_heap=[]
    try:
      for guest in fs.files:
        if not guest.endswith(('.DLL','.EXE')) or fs.files[guest]['size']<64:continue
        raw=fs.content(guest)
        try:p=pe(raw)
        except pefile.PEFormatError:continue
        slots={s.address:(d.dll.decode().lower(),s.name.decode()) for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[])for s in d.imports if s.name and s.name.decode()in WANTED}
        name=guest.rsplit('/',1)[-1].lower()
        if name=='ntdll.dll':
            flow=Flow(p)
            for a,(size,op,args)in flow.lite.items():
                if op=='call' and args in ['0x53e2','0x545c']:direct_heap.append(dict(rva=a,callee_rva=int(args,16),bytes=p.get_data(a,size).hex(),direct_reachable=a in flow.direct,address_taken_reachable=a in flow.address_taken))
        if not slots:continue
        flow=Flow(p);digest=hashlib.sha256(raw).hexdigest();put(OUT/'consumer-images'/name,raw);count=0
        for a,(size,op,args)in flow.lite.items():
            if op!='call' or size!=6:continue
            b=p.get_data(a,6)
            if b[:2]!=b'\xff\x15':continue
            slot=int.from_bytes(b[2:],'little')
            if slot not in slots:continue
            dll,symbol=slots[slot];start=a+size;cone=flow.cone(start);regs={r:proof(cone,start,r)for r in ['eax','ecx','edx']};flags={f:flags_dead(cone,start,[f])for f in ['CF','PF','AF','ZF','SF','OF']};context=[]
            for i in md.disasm(p.get_data(start,32),start):
                context.append(dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
                if i.mnemonic.startswith('ret') or len(context)>=8:break
            rows.append(dict(module=name,guest_path=guest,image_sha256=digest,rva=a,rva_hex=hex(a),bytes=b.hex(),image_base=p.OPTIONAL_HEADER.ImageBase,iat=slot,callee_module=dll,callee=symbol,
                direct_reachable=a in flow.direct,address_taken_reachable=a in flow.address_taken,register_death=regs,flag_death=flags,following=context,
                code_reads_and_indirect_entries_closed=False,exception_contract='UNRESOLVED',integration=False,dynamic_frequency=None));count+=1
        images.append(dict(module=name,path=guest,sha256=digest,base=p.OPTIONAL_HEADER.ImageBase,calls=count,source_file=str((OUT/'consumer-images'/name).relative_to(ROOT))))
    finally:fs.close()
    emit('consumer-catalog.json',dict(rows=rows,images=images,NTDLL_direct_heap_consumers=direct_heap,computed_imports_and_GetProcAddress_consumers_closed=False,interprocedural_returns_not_assumed_volatile=True))
    print('Consumers',len(rows),dict(collections.Counter(x['callee']for x in rows)),'internal heap calls',len(direct_heap),flush=True)

if __name__=='__main__':main()
