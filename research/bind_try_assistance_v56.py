from v56_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    folder=ROOT/'performance-v55/selected-route-steady386-r2/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=kernel.OPTIONAL_HEADER.ImageBase;md=Cs(CS_ARCH_X86,CS_MODE_32)
    windows=[('actual-UD-hook',0x40b03,6),('inherited-hook-target',0xf5670,15),('genuine386-wrapper',0xf2b40,45),
        ('privilege-dispatch',0xf2800,24),('generic-guard-and-CS-dispatch',0xdbe40,63),('user-Try-allowlist',0xea31d,60),
        ('Try-user-fetch-write-guard-and-worker',0xea981,0x14f)]
    bindings=[]
    for label,start,size in windows:
        disk=kernel.get_data(start,size);resident=cap.read(base+start,size);assert disk==resident,label
        bindings.append(dict(label=label,RVA=start,bytes=size,sha256=hashlib.sha256(disk).hexdigest(),disk_resident_equal=True,
            instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(disk,start)]))
    ntdll=pe((REF/'sources/ntdll.dll').read_bytes());original=pe((ROOT/'performance-v55/original-sources/ntdll.dll').read_bytes())
    raw=ntdll.get_data(0x7708,0x4c);assert raw==original.get_data(0x7708,0x4c)
    user=[];unknown=[]
    for row in meta['all_process_modules']:
        if row['module'].lower()!='ntdll.dll':continue
        try:
            resident=cap.read(row['base']+0x7708,len(raw),row['CR3']);assert resident==raw
            user.append(dict(process=row['process'],CR3=row['CR3'],loaded_base=row['base'],disk_resident_equal=True,sha256=hashlib.sha256(resident).hexdigest()))
        except (ValueError,struct.error)as error:unknown.append(dict(process=row['process'],reason=str(error)))
    assert kernel.get_data(0xeaaae,2)==bytes.fromhex('8917')and kernel.get_data(0xeaab2,5)==bytes.fromhex('8b07894544')
    emit('NTDLL-Try/selected-assistance-source-binding.json',dict(kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),
        NTDLL_sha256=sha(REF/'sources/ntdll.dll'),original_NTDLL_sha256=sha(ROOT/'performance-v55/original-sources/ntdll.dll'),
        RAM_sha256=sha(ram),bindings=bindings,NTDLL_original_disk_body_equal=True,NTDLL_present_process_bindings=user,unknown_user_bindings=unknown,
        user_CS1B_forces_generic_dispatch_at_F280D_not_driver_module_walk=True,
        conditional_route=['40B03','F5670','F2B40 genuine386 accepted','F2800 CS1B','DBE40 family3/UP/CS1B','EA31D EIP77F67716','EA981 fetch/operand guards','EAAA1 worker','3F844 common trap return'],
        all_guard_successes_and_KeNumberProcessors_domain_still_required=True,
        NTDLL_CMPXCHG_attempts_prior_cohort=84,Try_specific_worker_commits_not_yet_measured=True,
        source_binding_is_not_dynamic_frequency_or_complete_IRET_certificate=True,
        failure_worker_two_target_reads_and_no_target_write=True,
        introduced_by_existing_adaptation_not_original_NT4_fallback=True,no_patch_or_candidate_admission=True))
    print('TryEnter assistance:7 kernel windows bound disk=RAM;',len(user),'present process NTDLL bodies bound; conditional user route and failure no-write distinguished',flush=True)

if __name__=='__main__':main()
