"""New stack/SEH/argument-fault domain; original controls have not been accepted."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from build_guest_v58 import build

def main():
    assert resumption_verified();budget(12_000_000)
    md=Cs(CS_ARCH_X86,CS_MODE_32);native=pe((REF/'sources/ntdll.dll').read_bytes());rows=[]
    for start,length,role in [(0x37784,25,'TIB stack limit FS8 and base FS4'),(0x377a0,7,'TIB exception list FS0'),
        (0x294a0,288,'Exception-list bounds/alignment, Next at0,Handler at4, disposition0continues'),
        (0x37620,74,'cdecl four-argument handler call and native registration restoration'),(0x1656c,77,'KiUserExceptionDispatcher and NtContinue')]:
        raw=native.get_data(start,length);rows.append(dict(RVA=start,bytes=raw.hex(),role=role,instructions=[dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex())for i in md.disasm(raw,start)]))
    assert native.get_data(0x37784,6).hex()=='64a108000000'and native.get_data(0x37790,6).hex()=='64a104000000'
    emit('prefix-argument-AV/NT4-TIB-SEH-byte-binding.json',dict(time_UTC=utcnow(),NTDLL_sha256=sha(REF/'sources/ntdll.dll'),bindings=rows,
        existing204byte_context_binding_sha256=sha(PARENT/'context-zero23/NT4-user-context-binding.json'),
        offsets_bound_to_this_NT4_image_not_borrowed_from_Windows2000_or_XP=True,no_guest_or_system_modification_by_this_reader=True))
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(PARENT/'context-enter20/candidate-helper.bin').read_bytes(),(PARENT/'context-zero23/candidate-helper.bin').read_bytes()]
    units=[b[:125]+bytes.fromhex('5f5e5b89ec5dc21000')for b in bodies]
    args=[]
    for version,unit in enumerate(units):
        ops=list(md.disasm(unit,0));load=next(i for i in ops if i.mnemonic=='mov'and i.op_str=='esi, dword ptr [ebp + 0xc]')
        args.append(dict(version=version,name=['original','ENTER20','zero23'][version],bytes=unit.hex(),argument_load_offset=load.address,
            expected_fault_ESP_delta=-176,expected_fault_EBP_delta=-4))
    header='static const BYTE ArgumentPayload58[3][134]={'+','.join('{'+','.join(str(v)for v in b)+'}'for b in units)+'};\n'
    put(ROOT/'prefix_argument_AV_payload_v58.h',header.encode());b=build(ROOT/'prefix_argument_AV_NT4_v58.c',OUT/'prefix-argument-AV-lab-r1')
    targets=[]
    for r in args:
        at=0x62000000+r['argument_load_offset'];line=f'{at:x} 3 5 0 32 8b750c\n'
        if line not in targets:targets.append(line)
    put(OUT/'prefix-argument-AV/targets.txt',''.join(targets).encode())
    emit('prefix-argument-AV/predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],header_sha256=sha(ROOT/'prefix_argument_AV_payload_v58.h'),
        TIB_SEH_binding_sha256=sha(OUT/'prefix-argument-AV/NT4-TIB-SEH-byte-binding.json'),units=args,journal='V58EAV.BIN',journal_bytes=65536,
        cases=12,normal_controls=6,new_fault_cases=6,seeds=[0,0xffffffff],source_FLAGS=0x202,
        code_address=0x62000000,custom_private_stack_bytes=32768,entry_SP_offset=0x5ff8,source_offset=0x600c,
        protected_argument_page_offset=0x6000,owned_SEH_record_offset=0x7f00,modified_own_TIB_fields=[0,4,8],
        own_TIB_restoration_required_after_every_case=True,SEH_original_next_saved_and_restored_never_modified=True,
        no_old_accepted_custom_stack_fault_campaign_exists=True,
        exception_criteria='Exactly one native NT4 read access violation at the own source-pointer argument load for each protected-page case; own SEH handler only changes that owned page permission and returns ContinueExecution0; OS CONTEXT51DWORD unchanged across handler API call.',
        normal_criteria='No exception; full8GPR and requiredFLAGS, source36B, synthetic128Bcontext, ownTIB restoration exact.',
        intermediate_fault_PC_GPR_and_context_difference_allowed_if_each_representation_recovers_correctly=True,
        current_stack_is_owned_thread_private_allocation=True,code_RX_after_initialization=True,
        code_scope='Own134B CPL3 prefix and common9B epilogue; no complete MM helper or kernel PE loaded.',
        not_automatic_ENTER_allocation_PF_SS_KD_NMI_or_CPL0_certificate=True,no_timing_or_admission=True))
    print('New NT4 own-stack argument AV bank prepared12cases; versions original/ENTER20/zero23; fault offsets',[r['argument_load_offset']for r in args],flush=True)

if __name__=='__main__':main()
