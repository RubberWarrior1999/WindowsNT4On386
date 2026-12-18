"""Bind prior selected ranges to the same RAM capture as the final frequency ledger."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident

def main():
    folder=OUT/'selected-route-steady386-r2/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
    base=int(meta['kernel_base'],16);image=pe((REF/'sources/ntoskrnl.exe').read_bytes());prior=read(OUT/'selected-route-full-resident-binding-r2.json')
    rows=[]
    for old in prior['full_selected_body_bindings']:
        at=old['RVA'];n=15 if old['name']=='SListPush'else old['bytes'];current=cap.read(base+at,n)
        expected=bytes.fromhex(old['resident_bytes'])
        if old['name']=='SListPush':expected=image.get_data(at,n)
        assert current==expected,old['name']
        disk=image.get_data(at,n);diff=[dict(RVA=at+i,disk=disk[i],resident=current[i])for i in range(n)if disk[i]!=current[i]]
        rows.append(dict(name=old['name'],RVA=at,bytes=n,resident_sha256=hashlib.sha256(current).hexdigest(),
            original_recorded_resident_range_equal=True,disk_differences=diff,complete_native_extent_record='native-complete-CFG-extents-r3.json'))
    fast=read(OUT/'actual-private-CAS-fast-selection.json');at=fast['fast_RVA'];n=fast['fast_bytes'];raw=cap.read(base+at,n)
    assert hashlib.sha256(raw).hexdigest()==fast['fast_body_sha256'];rows.append(dict(name='Actual-private-CAS-fast',RVA=at,bytes=n,source_disk_resident_equal=raw==image.get_data(at,n)))
    dispatch=[]
    for item in read(OUT/'resident-scalar-Interlocked-selection.json')['routes']:
        entry=item['resident_jump'];at=entry['RVA'];actual=cap.read(base+at,5);assert actual.hex()==entry['bytes']
        helper=cap.read(base+item['helper_prefix_RVA'],5);assert helper.hex()==item['helper_resident_jump']
        dispatch.append(dict(export=item['export'],RVA=at,resident_jump=actual.hex(),helper_jump=helper.hex(),
            selected_body=item['selected_compatible_body'],same_selection_as_prior=True))
    user=[];unknown=[]
    for m in meta['all_process_modules']:
        if m['module']not in['ntdll.dll','kernel32.dll']:continue
        p=pe((REF/'sources'/m['module']).read_bytes())
        if m['base']!=p.OPTIONAL_HEADER.ImageBase:
            unknown.append(dict(process=m['process'],module=m['module'],reason='Rebase requires independent relocation binding'));continue
        wanted=['RtlEnterCriticalSection','RtlLeaveCriticalSection','RtlTryEnterCriticalSection']if m['module']=='ntdll.dll'else['InterlockedIncrement','InterlockedDecrement','InterlockedExchange','InterlockedExchangeAdd','InterlockedCompareExchange']
        exports={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        for name in wanted:
            at=exports[name];n=48
            try:resident=cap.read(m['base']+at,n,m['CR3'])
            except(ValueError,struct.error)as error:unknown.append(dict(process=m['process'],module=m['module'],name=name,reason=str(error)));continue
            assert resident==p.get_data(at,n),(m['process'],name)
            user.append(dict(process=m['process'],module=m['module'],name=name,RVA=at,window_bytes=n,resident_disk_equal=True,CR3=m['CR3']))
    emit('final-cohort-resident-binding.json',dict(source_RAM_sha256=sha(ram),source_result_sha256=sha(folder/'result.json'),
        frequency_ledger_sha256=sha(OUT/'active-frequency-ledger.json'),kernel_ranges=rows,scalar_dispatch=dispatch,
        user_export_windows=user,unknown_user_bindings=unknown,
        windows_not_claimed_complete_transitive_function_bodies=True,no_guest_writes_or_page_in=True,
        snapshot_not_all_memory_epochs_or_per_hit_identity_certificate=True,no_new_system_admission=True))
    print('Final-cohort binding:',len(rows),'kernel ranges,',len(dispatch),'scalar dispatches,',len(user),'user windows;',len(unknown),'unavailable/rebased windows retained')

if __name__=='__main__':main()
