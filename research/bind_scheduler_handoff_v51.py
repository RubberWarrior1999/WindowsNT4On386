"""Bind the discovered NT4 scheduler instructions to a NEW v51 RAM capture."""
from v51_common import *
from verify_runtime_v17 import PresentCapture
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    folder=OUT/'SHELL-lifecycle386-r2';ram=folder/'reports/run/guest-ram.bin'
    runtime=read(folder/'reports/run/result.json');cap=PresentCapture.__new__(PresentCapture)
    cap.data=ram.read_bytes();cap.base=int(runtime['kernel_base'],16)
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes())
    pcr_self=cap.val(0xffdff01c);prcb=cap.val(0xffdff020);assert pcr_self==0xffdff000
    regions=[(0x42f2d,0x42f73,'first scheduler publication and swap call'),
        (0x43055,0x43075,'second scheduler publication and swap call'),
        (0x43160,0x43217,'actual stack handoff and same-process return'),
        (95566,95570,'wait path writes thread state 5')]
    md=Cs(CS_ARCH_X86,CS_MODE_32);bound=[]
    for a,b,label in regions:
        expected=image.get_data(a,b-a);actual=cap.read(cap.base+a,b-a)
        assert actual==expected,(label,a)
        bound.append(dict(label=label,start_rva=a,end_rva=b,bytes=actual.hex(),sha256=hashlib.sha256(actual).hexdigest(),
            instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(actual,a)]))
    for a in [274267,274535]:assert cap.read(cap.base+a,6)==bytes.fromhex('89b324010000')
    assert cap.read(cap.base+274866,3)==bytes.fromhex('8b6628')
    emit('NT4-scheduler-handoff-live-byte-binding.json',dict(passed=True,
        RAM_sha256=sha(ram),runtime_sha256=sha(folder/'reports/run/result.json'),source_sha256=sha(source),
        kernel_base=cap.base,PCR_Self=pcr_self,PCR_PRCB=prcb,
        current_thread_absolute_slot=0xffdff124,current_thread_relative_slot=0x124,
        publication_rvas=[274267,274535],new_stack_load_rva=274866,
        old_stack_save_rva=274807,thread_saved_stack_offset_from_actual_bytes=0x28,
        state_write_rva=95566,state_offset_from_actual_bytes=0x2d,state_written=5,
        regions=bound,
        conclusion='On both decoded normal paths the current-thread pointer is published before the call that loads the new ESP. CurrentThread alone cannot identify the executing stack during this interval.',
        byte_binding_is_not_a_live_instruction_retirement_trace=True,
        zero_clock_intervals_inferred=True,zero_cycles_subtracted=True,
        same_CR3_thread_identity_not_assumed=True,
        scheduler_all_path_coverage=False,exclusive_IRQ_DPC_accounting=False,
        remaining=['Dynamically bind publication/stack retirement with actual object generations and interrupt nesting','Cover other handoffs, IRQ/DPC entry-return, exception/task transitions and event loss','Qualify postcommit clock debit attribution independently']))
    print('NT4 own v51 RAM binding: two early CurrentThread publications, later MOV ESP,[ESI+28]; no timing correction',flush=True)

if __name__=='__main__':main()
