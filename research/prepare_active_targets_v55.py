"""Bound native/adapted selected routes, boot patch provenance, and compact probes."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86 import X86_OP_IMM

def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());kbase=kernel.OPTIONAL_HEADER.ImageBase
    original=pe((OUT/'original-sources/ntoskrnl.exe').read_bytes())
    fs=FAT16(WORK/'disk-cas-lab.img')
    try:hal_raw=fs.content('/WINNT/SYSTEM32/HAL.DLL')
    finally:fs.close()
    assert hashlib.sha256(hal_raw).hexdigest()=='c896c0faa42bf03dbb4db1db61c5407346b6a12d5e7552184e4b8360c9ec4af6'
    hal=pe(hal_raw);halbase=hal.OPTIONAL_HEADER.ImageBase
    k32=pe((REF/'sources/kernel32.dll').read_bytes());ubase=k32.OPTIONAL_HEADER.ImageBase
    ntdll=pe((REF/'sources/ntdll.dll').read_bytes());nbase=ntdll.OPTIONAL_HEADER.ImageBase
    cap=Resident.__new__(Resident);ram=ROOT/'performance-v54/api-second-site386-r1/reports/run/guest-ram.bin'
    assert sha(ram)==read(ram.parent/'result.json')['ram_sha256'];cap.data=ram.read_bytes()
    selection=[];runtime_override={}
    for entry,target,store1,store4 in [(0x3e3d0,0x3e3ec,0xcc5cb,0xcc5d3),(0x3e320,0x3e368,0xcc5e2,0xcc5ea),
        (0x3e344,0x3e37c,0xcc5f9,0xcc601),(0x3e45c,0x3e428,0xcc610,0xcc618)]:
        expected=b'\xe9'+struct.pack('<i',target-entry-5);resident=cap.read(kbase+entry,5)
        assert resident==expected
        assert original.get_data(store1,3)==bytes.fromhex('c600e9')
        assert original.get_data(store4,3)==bytes.fromhex('894801')
        assert kernel.get_data(store1,3)==original.get_data(store1,3) and kernel.get_data(store4,3)==original.get_data(store4,3)
        runtime_override[entry]=expected
        selection.append(dict(entry=entry,selected_target=target,original_disk=original.get_data(entry,5).hex(),
            installed_disk=kernel.get_data(entry,5).hex(),post_init_resident=resident.hex(),
            original_NT4_initialization_byte_store=store1,original_NT4_initialization_offset_store=store4,
            selected_jump_matches_original_relative_encoding=True))
    emit('stock-CPU-selection-binding.json',dict(original_kernel_sha256=sha(OUT/'original-sources/ntoskrnl.exe'),
        installed_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),source_RAM_sha256=sha(ram),
        original_selection_condition='ID-bit writability / CPUID leaf-1 EDX bit 8 (0x100), not opcode presence alone',
        source_condition_bytes=original.get_data(0xcc594,0x2b).hex(),selections=selection,
        four_original_initialization_redirects_not_new_adaptations=True,
        static_and_snapshot_binding_not_yet_a_new_dynamic_frequency=True))
    baseline=ROOT/'kernel-386-v16/user-source/kernel32.dll';assert sha(baseline)=='f15536cf2ae195aa8dce8912518a77d6bf993f4bff2ac0cd027f6d0515dc2c9a'
    old_user=pe(baseline.read_bytes());user_origins=[]
    for name,start,size in [('InterlockedIncrement',0x5110,17),('InterlockedDecrement',0x5124,17),
        ('InterlockedExchange',0x5138,19),('InterlockedCompareExchange',0x514c,19),('InterlockedExchangeAdd',0x5160,15)]:
        a=old_user.get_data(start,size);b=k32.get_data(start,size)
        user_origins.append(dict(name=name,RVA=start,normalized_original_baseline=a.hex(),adapted_disk=b.hex(),
            same_bytes=a==b,adaptation='selected native XCHG wrapper' if name=='InterlockedExchange' else 'private CAS syscall bridge' if name=='InterlockedCompareExchange' else 'original instruction body, existing general #UD assistance on 386'))
    emit('user-HAL-route-lineage.json',dict(HAL=dict(whole_module_hash_matches_retained_original_manifest=True,
        sha256=hashlib.sha256(hal_raw).hexdigest(),bytes=len(hal_raw),native_UP_spins_and_IRQL_not_Interlocked_exports=True),
        KERNEL32_normalized_original_path=str(baseline.relative_to(ROOT)),baseline_sha256=sha(baseline),
        normalized_baseline_is_not_claimed_pristine_header_image=True,KERNEL32=user_origins,
        adaptation_build_metadata_sha256=sha(ROOT/'kernel-386-v20/cas.json'),
        NTDLL_Interlocked_named_exports=[e.name.decode() for e in ntdll.DIRECTORY_ENTRY_EXPORT.symbols if e.name and b'Interlocked' in e.name],
        NTDLL_inline_and_critical_section_routes_not_excluded_by_absent_export_names=True))
    targets=[];byPC={}
    def add(module,image,base,at,label,kind,override=None):
        pc=base+at
        if pc in byPC:
            byPC[pc]['labels'].append(label);return
        raw=override or image.get_data(at,15);op=next(md.disasm(raw,at,count=1))
        row=dict(id=len(targets)+1,module=module,RVA=at,pc=pc,bytes=op.bytes.hex(),
            labels=[label],kind=kind,first_instruction=op.mnemonic+' '+op.op_str,
            static_presence_is_not_frequency=True)
        targets.append(row);byPC[pc]=row
    for image,module,base in [(kernel,'ntoskrnl.exe',kbase),(hal,'hal.dll',halbase)]:
        for e in image.DIRECTORY_ENTRY_EXPORT.symbols:
            if not e.name:continue
            name=e.name.decode()
            if 'Interlocked' in name or 'SpinLock' in name or module=='hal.dll' and ('Irql' in name or 'IRQL' in name):
                add(module,image,base,e.address,name,'export entry',runtime_override.get(e.address))
    for name,at in [('SListPop-native-UP',0x3e368),('SListPush-native-UP',0x3e37c),('Compare64-native-UP',0x3e3ec),
        ('AddLarge-CX8-redirect',0x3e45c),('CPU-detector-adaptation',0xf2b90),('CPU-compatible-adaptation',0xf2c00),
        ('PrepareWrite-adaptation',0xf2c40),('CAS-private-QSI-gate',0xf9f60),('CAS-private-worker',0xf9d40),
        ('user-UD-dispatch-adaptation',0xf56f0),('original-UD-hook',0x40b03),('unknown-UD-fallback',0x40b37)]:
        add('ntoskrnl.exe',kernel,kbase,at,name,'native or adapted route',runtime_override.get(at))
    for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols:
        if not e.name:continue
        name=e.name.decode()
        if name in ['IoAllocateMdl','IoFreeMdl','MmSizeOfMdl','MmCreateMdl','MmProbeAndLockPages','MmUnlockPages',
            'MmMapLockedPages','MmUnmapLockedPages','MmAccessFault','ExAllocatePoolWithTag','ExFreePool',
            'NtQuerySystemInformation','KeWaitForSingleObject','KeWaitForMultipleObjects','KeSetEvent']:
            add('ntoskrnl.exe',kernel,kbase,e.address,name,'memory or OS service')
        if name in ['InterlockedIncrement','InterlockedDecrement','InterlockedExchange','InterlockedExchangeAdd','InterlockedCompareExchange']:
            for op in md.disasm(kernel.get_data(e.address,24),e.address):
                if op.mnemonic=='jmp' and op.operands[0].type==X86_OP_IMM:
                    target=op.operands[0].imm
                    if target>=0xe5000:add('ntoskrnl.exe',kernel,kbase,target,name+'-static-adaptation','adapted helper entry')
                    break
    for e in k32.DIRECTORY_ENTRY_EXPORT.symbols:
        if e.name and b'Interlocked' in e.name:add('kernel32.dll',k32,ubase,e.address,e.name.decode(),'public user API')
    for at,name in [(0x5c0be,'selected-native-XCHG'),(0x5c0d1,'native-486-CMPXCHG'),(0x5c110,'adapted-CAS-wrapper'),
        (0x511a,'Increment-XADD-attempt'),(0x512e,'Decrement-XADD-attempt'),(0x5169,'ExchangeAdd-XADD-attempt')]:
        add('kernel32.dll',k32,ubase,at,name,'selected worker or instruction attempt')
    wanted=['RtlEnterCriticalSection','RtlLeaveCriticalSection','RtlTryEnterCriticalSection',
        'RtlInitializeCriticalSection','RtlDeleteCriticalSection','RtlAllocateHeap','RtlFreeHeap','RtlLockHeap','RtlUnlockHeap',
        'RtlAcquireResourceExclusive','RtlReleaseResource','NtWaitForSingleObject','NtAllocateVirtualMemory',
        'NtFreeVirtualMemory','NtQuerySystemInformation','NtReadFile','NtWriteFile']
    for e in ntdll.DIRECTORY_ENTRY_EXPORT.symbols:
        if e.name and e.name.decode() in wanted:add('ntdll.dll',ntdll,nbase,e.address,e.name.decode(),'native DLL synchronization or syscall')
    for r in selection:
        for key in ['original_NT4_initialization_byte_store','original_NT4_initialization_offset_store']:
            add('ntoskrnl.exe',kernel,kbase,r[key],'original-init-'+key+'-'+hex(r['entry']),'original boot selection store')
    assert len(targets)<=256
    lines=''.join(f"{r['pc']:x} {len(bytes.fromhex(r['bytes']))} {r['id']} {r['bytes']}\n" for r in targets)
    put(OUT/'active-route-targets.txt',lines.encode())
    event_targets=[r for r in targets if r['kind']=='original boot selection store']
    put(OUT/'stock-init-event-targets.txt',''.join(f"{r['pc']:x} {len(bytes.fromhex(r['bytes']))} 5 0 32 {r['bytes']}\n" for r in event_targets).encode())
    emit('active-route-targets.json',dict(targets=targets,target_count=len(targets),
        shared_PC_aliases_not_double_counted=True,
        source_modules=dict(kernel=sha(REF/'sources/ntoskrnl.exe'),KERNEL32=sha(REF/'sources/kernel32.dll'),
            NTDLL=sha(REF/'sources/ntdll.dll'),HAL=hashlib.sha256(hal_raw).hexdigest()),
        prototype='Byte-attested entry attempts and no-abort completion by phase/CPL; not universal retirement',
        boot_snapshot_expected_runtime_jumps_explicit=True,full_image_and_allocation_generations_not_inferred_per_hit=True,
        user_phase_frequency_is_workload_specific_not_global_OS_frequency=True))
    print('Active route probes prepared:',len(targets),'unique PCs; eight short stock-init stores; aliases deduplicated',flush=True)

if __name__=='__main__':main()
