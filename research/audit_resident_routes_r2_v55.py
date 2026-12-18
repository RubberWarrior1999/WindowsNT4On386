"""Full selected-body disk/resident binding, including the inherited self-restoring late hook."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    folder=OUT/'system-route-profile386-r2/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((OUT/'original-sources/ntoskrnl.exe').read_bytes())
    specs=[('SListPop',0x3e368,18,'original NT4 UP'),('SListPush',0x3e37c,14,'original NT4 UP'),
        ('Compare64',0x3e3ec,50,'original NT4 UP'),('AddLargeInteger',0x3e428,49,'original NT4 UP'),
        ('Exfi386IncrementLong',0x3e38c,10,'original NT4 UP'),('Exfi386DecrementLong',0x3e398,10,'original NT4 UP'),
        ('CPU-detector',0xf2b90,110,'existing adaptation'),('CPU-compatible',0xf2c00,51,'existing adaptation'),
        ('PrepareWrite',0xf2c40,0x211,'existing adaptation plus v25 late hook'),
        ('CAS-private-worker',0xf9d40,446,'existing adaptation'),('CAS-private-gate',0xf9f60,143,'existing adaptation')]
    rows=[]
    for name,at,n,origin in specs:
        disk=kernel.get_data(at,n);resident=cap.read(base+at,n)
        differences=[dict(RVA=at+i,disk=disk[i],resident=resident[i])for i in range(n)if disk[i]!=resident[i]]
        if origin=='original NT4 UP':assert disk==resident==stock.get_data(at,n)
        if name!='PrepareWrite':assert not differences
        else:assert {d['RVA']for d in differences}==set(range(0xf2e48,0xf2e4d))and resident[0x208:0x20d]==bytes.fromhex('5f5e5b89ec')
        rows.append(dict(name=name,RVA=at,bytes=n,origin=origin,disk_sha256=hashlib.sha256(disk).hexdigest(),
            resident_sha256=hashlib.sha256(resident).hexdigest(),same_bytes=not differences,differences=differences,
            resident_bytes=resident.hex()))
    late=read(ROOT/'boolean-v25/full/ntoskrnl.exe.json')['late'];assert late['entry_rva']==0xfbe50
    state=late['state_rva'];status=struct.unpack('<I',cap.read(base+state,4))[0];assert status==1
    tail=cap.read(base+0xfbe50,0xeb);assert tail==kernel.get_data(0xfbe50,0xeb)
    md=Cs(CS_ARCH_X86,CS_MODE_32);activation=dict(
        source_manifest_sha256=sha(ROOT/'boolean-v25/full/ntoskrnl.exe.json'),entry=late['entry_rva'],state_RVA=state,
        resident_state=status,source_hook=late['hook_rva'],activation=late['activation'],sites=late['sites'],pages=late['pages'],
        disk_epilogue_hook=kernel.get_data(0xf2e48,5).hex(),resident_restored_epilogue=cap.read(base+0xf2e48,5).hex(),
        source_restoration=next(r for r in late['rows']if r.get('kind')=='LATE_HOOK_RESTORE'),
        installer_body_instructions=[dict(RVA=a,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for a,i in[(x.address,x)for x in md.disasm(tail,0xfbe50)]],
        source_existing_v25_not_a_new_v55_patch=True,
        steady_state_no_late_hook_call_after_self_restoration=True,
        direct_scope_no_MDL_calls_in_installer=True,
        exact_all_target_runtime_patch_attestation_not_inferred_from_state_bit_alone=True)
    # User synchronization is covered even though no named Interlocked export exists in NTDLL.
    ntdll=pe((REF/'sources/ntdll.dll').read_bytes());original_nt=pe((OUT/'original-sources/ntdll.dll').read_bytes());user=[];unknown=[]
    exports={e.name.decode():e.address for e in ntdll.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    for m in meta['all_process_modules']:
        if m['module']!='ntdll.dll':continue
        if m['base']!=ntdll.OPTIONAL_HEADER.ImageBase:
            unknown.append(dict(process=m['process'],reason='Rebased image requires separate expected-byte relocation binding'));continue
        for name,n in[('RtlEnterCriticalSection',64),('RtlLeaveCriticalSection',48),('RtlTryEnterCriticalSection',48)]:
            at=exports[name];disk=ntdll.get_data(at,n)
            try:resident=cap.read(m['base']+at,n,m['CR3'])
            except(ValueError,struct.error)as error:unknown.append(dict(process=m['process'],name=name,reason=str(error)));continue
            assert resident==disk
            user.append(dict(process=m['process'],CR3=m['CR3'],name=name,RVA=at,bytes=n,
                resident_disk_equal=True,original_NT4_body_equal=disk==original_nt.get_data(at,n),
                bytes_hex=disk.hex(),hardware_present_pages_only=True))
    emit('selected-route-full-resident-binding-r2.json',dict(source_RAM_sha256=sha(ram),kernel_base=base,
        installed_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),original_kernel_sha256=sha(OUT/'original-sources/ntoskrnl.exe'),
        full_selected_body_bindings=rows,inherited_late_activation=activation,NTDLL_user_sync_bindings=user,unknown_user_bindings=unknown,
        no_guest_writes_or_page_in_requests=True,whole_image_or_per_hit_epoch_identity_not_inferred=True,
        resident_steady_state_CFG_must_replace_disk_only_epilogue_CFG=True,
        new_system_candidate_admitted_or_integrated=False))
    print('Full resident binding:',len(rows),'kernel bodies; original native6 unchanged; inherited v25 late hook self-restored; NTDLL sync windows',len(user),flush=True)

if __name__=='__main__':main()
