"""Derive only consumed NT4 x86 context fields from original NT4 NTDLL bytes."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from audit_runtime_interlocked_v55 import Resident

def main():
    p=pe((REF/'sources/ntdll.dll').read_bytes());original=pe((ROOT/'performance-v55/original-sources/ntdll.dll').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    exports={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name};functions=[]
    for name,size in [('RtlInitializeContext',140),('RtlRaiseException',140),('KiUserExceptionDispatcher',76)]:
        a=exports[name];raw=p.get_data(a,size);assert raw==original.get_data(a,size)
        functions.append(dict(name=name,RVA=a,bytes=raw.hex(),original_NT4_window_equal=True,instructions=[dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex())for i in md.disasm(raw,a)]))
    raiseops={i['asm']for i in functions[1]['instructions']}
    for off,reg in [(0xa4,'ebx'),(0xa8,'edx'),(0xa0,'esi'),(0x9c,'edi')]:assert 'mov dword ptr [eax + '+hex(off)+'], '+reg in raiseops
    for off in [0xb8,0xc4,0xb4,0xc0]:assert any('[eax + '+hex(off)+']'in op for op in raiseops)
    fields=dict(SegGs=0x8c,SegFs=0x90,SegEs=0x94,SegDs=0x98,Edi=0x9c,Esi=0xa0,Ebx=0xa4,Edx=0xa8,Ecx=0xac,Eax=0xb0,Ebp=0xb4,Eip=0xb8,SegCs=0xbc,EFlags=0xc0,Esp=0xc4,SegSs=0xc8)
    resident=[]
    for label in ['paint-diagnostic386-r2','paint-startup386-r1']:
        f=OUT/label/'reports/run';meta=read(f/'result.json');ram=f/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];c=Resident.__new__(Resident);c.data=ram.read_bytes()
        module=next(x for x in meta['all_process_modules']if x['module'].lower()=='ntdll.dll'and x['process'].lower()=='winlogon.exe')
        for row in functions:
            try:b=c.read(module['base']+row['RVA'],len(bytes.fromhex(row['bytes'])),module['CR3']);resident.append(dict(cohort=label,name=row['name'],resident_equal=b.hex()==row['bytes'],RAM_sha256=sha(ram)))
            except(ValueError,struct.error)as ex:resident.append(dict(cohort=label,name=row['name'],unavailable=str(ex)))
    emit('context-zero23/NT4-user-context-binding.json',dict(time_UTC=utcnow(),NTDLL_reference_sha256=sha(REF/'sources/ntdll.dll'),original_NT4_sha256=sha(ROOT/'performance-v55/original-sources/ntdll.dll'),
        functions=functions,consumed_context_offsets=fields,consumed_prefix_bytes=204,
        EAX_ECX_derivation='RtlRaiseException saves EAX/ECX at EBP-24h/-28h, context baseEBP-D4h, yieldingB0h/ACh',
        floating_part_opaque_not_interpreted=True,extended_register_or_later_OS_fields_not_consumed=True,
        ExceptionRecord_address_offset0c_observed_in_RtlRaiseException=True,
        dispatcher_continuation='KiUserExceptionDispatcher calls RtlDispatchException and NtContinue for handled contexts',
        resident_windows=resident,unavailable_pages_not_forced_in=True,
        planned_test_scope='Owned CPL3 initialization-prefix bytes under real NT4 user exception dispatch; not CPL0 KD,NMI or full kernel-helper certificate',
        no_Windows2000_XP_structures_binaries_or_certificates_transferred=True,no_accepted_debug_campaign_replayed=True))
    print('NT4 user context204byte consumed prefix bound to original NTDLL instructions; later extension fields untouched; CPL0/KD not certified',flush=True)

if __name__=='__main__':main()
