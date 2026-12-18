"""Original NTDLL native RMW fast paths versus real post-386 synchronization paths."""
from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    image=pe((REF/'sources/ntdll.dll').read_bytes());original=pe((OUT/'original-sources/ntdll.dll').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    functions=[]
    for name,start,size in[('RtlEnterCriticalSection',0x7600,0xc8),('RtlLeaveCriticalSection',0x76d0,0x37),('RtlTryEnterCriticalSection',0x7708,0x4d)]:
        raw=image.get_data(start,size);assert raw==original.get_data(start,size)
        instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(raw,start)]
        functions.append(dict(name=name,RVA=start,bytes=size,original_NT4_body_unchanged=True,instructions=instructions))
    points=[(0x7611,'RtlEnter-native-LOCK-INC','native386'),(0x7668,'RtlEnter-recursive-spin-field-native-LOCK-INC','native386'),
        (0x76de,'RtlLeave-final-native-LOCK-DEC','native386'),(0x7700,'RtlLeave-recursive-native-LOCK-DEC','native386'),
        (0x7716,'RtlTryEnter-CMPXCHG-attempt','post386 requires existing assistance'),
        (0x768d,'RtlEnter-spin-CMPXCHG-attempt','post386 available spin-count branch')]
    previous=read(OUT/'active-route-targets-r5.json');targets=previous['targets'];base=image.OPTIONAL_HEADER.ImageBase
    for at,label,kind in points:
        assert not any(t['pc']==base+at for t in targets)
        i=next(md.disasm(image.get_data(at,15),at,count=1))
        targets.append(dict(id=len(targets)+1,module='ntdll.dll',RVA=at,pc=base+at,bytes=i.bytes.hex(),labels=[label],
            kind=kind,first_instruction=i.mnemonic+' '+i.op_str,static_presence_is_not_frequency=True))
    emit('NTDLL-selected-sync-origin-and-contracts.json',dict(NTDLL_sha256=sha(REF/'sources/ntdll.dll'),
        original_NTDLL_sha256=sha(OUT/'original-sources/ntdll.dll'),functions=functions,
        no_named_Interlocked_exports_not_absence_of_native_or_assisted_atomics=True,
        Enter_normal_zero_spin_field_path='Original386-native LOCK INC plus ZF dispatch; successful owner/recursion publication and reentry/wait paths retained',
        Leave_original_path='Recursion decrement; final owner cleared before LOCK DEC; nonnegative count enters native wake helper',
        TryEnter='Original LOCK CMPXCHG requires existing386 assistance, unlike native LOCK INC/DEC. Do not label all original NTDLL paths native386.',
        spin_field_nonzero_path_available_not_presumed_selected=True,
        returned_status_or_boolean_not_raw_counter=True,
        atomicity='Native locked RMW can serialize the count across CPUs; critical-section ownership, waiter/wakeup protocol, lifetime and memory ordering still require the composed algorithm',
        memory='User-mode live ordinary critical-section object and TEB; no unsupported nonpaged-data assumption imported from kernel ExInterlocked',
        fault='Partial state is possible after count acquisition if later owner/recursion access faults; no automatic rollback inferred',
        unknown_wait_spin_exception_debug_and_all_caller_contracts_remain_open=True,
        no_new_replacement_or_certificate_transferred_to_other_Windows=True))
    put(OUT/'active-route-targets-r6.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r6.json',dict(previous,revision=6,target_count=len(targets),targets=targets,
        previous_revision_sha256=sha(OUT/'active-route-targets-r5.json'),NTDLL_sync_audit_sha256=sha(OUT/'NTDLL-selected-sync-origin-and-contracts.json')))
    protocol=read(OUT/'branch-route-predeclared-r3.json');protocol.update(revision=4,target_sha256=sha(OUT/'active-route-targets-r6.json'),
        NTDLL_native_RMW_and_post386_spin_TryEnter_separated=True)
    emit('branch-route-predeclared-r4.json',protocol)
    print('NTDLL original bodies bound: native LOCK INC/DEC, assisted CMPXCHG TryEnter and available spin branch separated;',len(targets),'probes total',flush=True)

if __name__=='__main__':main()
