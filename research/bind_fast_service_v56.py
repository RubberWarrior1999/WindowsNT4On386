from v56_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    k=pe((REF/'sources/ntoskrnl.exe').read_bytes());u=pe((REF/'sources/kernel32.dll').read_bytes());base=k.OPTIONAL_HEADER.ImageBase;md=Cs(CS_ARCH_X86,CS_MODE_32);rows=[]
    for folder in[ROOT/'performance-v55/selected-route-steady386-r2/reports/run',OUT/'sync-desktop386-r2/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
        body=cap.read(base+0xfa080,346);assert body==k.get_data(0xfa080,346)
        jump=cap.read(base+0x588bc,5);op=next(md.disasm(jump,0x588bc));assert op.mnemonic=='jmp'and op.op_str==hex(0xfa080)
        users=[];unknown=[]
        for m in meta['all_process_modules']:
            if m['module'].lower()!='kernel32.dll':continue
            try:
                assert m['base']==u.OPTIONAL_HEADER.ImageBase
                raw=cap.read(m['base']+0x5c110,0x47,m['CR3']);assert raw==u.get_data(0x5c110,0x47)
                users.append(dict(process=m['process'],CR3=m['CR3'],bridge_disk_resident_equal=True,CPU_selector_byte=cap.read(m['base']+0x5c000,1,m['CR3'])[0]))
            except(ValueError,struct.error)as error:unknown.append(dict(process=m['process'],reason=str(error)))
        rows.append(dict(cohort=str(folder.parent.parent.relative_to(ROOT)),RAM_sha256=sha(ram),full_fast_body_disk_resident_equal=True,
            fast_body_sha256=hashlib.sha256(body).hexdigest(),actual_QSI_jump=jump.hex(),selected_target_RVA=0xfa080,
            kernel_CPU_cache=cap.read(base+0xf9c90,1)[0],KeNumberProcessors=cap.read(base+0x4b440,1)[0],present_bridges=users,unknown=unknown))
    a=read(OUT/'sync-desktop386-r2-analysis.json');raw=a['raw_API_cases'];controls=all((r['raw_snapshot'][8]&~0x8d5)==0x202 for r in raw)
    emit('private-fast-service/source-binding.json',dict(kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),kernel32_sha256=sha(REF/'sources/kernel32.dll'),cohorts=rows,
        body_bytes=346,source_RVA=0xfa080,bridge_RVA=0x5c110,private_class='386CA500h',
        introduced_by_existing_adaptation_not_original_NT4=True,
        three_FLAG_images=['Entry kernel flags saved by PUSHFD and restored by POPFD','Transient comparison flags inside atomic worker','Saved user trap-frame FLAGS: only CF cleared as handled channel; user bridge reconstructs arithmetic CMP flags'],
        existing_raw80_nonarithmetic_PUSHFD_visible_bits_equal_202=controls,
        raw_source_arithmetic_matches=all(r['matches_source_arithmetic_FLAGS']for r in raw),
        whole_syscall_APC_debug_fault_lifetime_and_MP_not_closed=True,no_new_patch_or_admission=True))
    assert controls
    print('Private fast QSI346B and K32 bridge bound in two closed cohorts; raw80 control bits202 preserved; three FLAGS images separated',flush=True)

if __name__=='__main__':main()
