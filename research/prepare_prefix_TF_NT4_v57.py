from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from build_guest_v57 import build

def main():
    binding=read(OUT/'context-zero23/NT4-user-context-binding.json');assert binding['consumed_prefix_bytes']==204
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(OUT/'context-zero23/candidate-helper.bin').read_bytes()]
    units=[b[:125]+bytes.fromhex('5f5e5b89ec5dc21000')for b in bodies];assert all(len(b)==134 for b in units)
    md=Cs(CS_ARCH_X86,CS_MODE_32);legal=[];traces=[];opslist=[]
    for version,unit in enumerate(units):
        ops=list(md.disasm(unit,0));assert sum(i.size for i in ops)==134;legal.append([i.address for i in ops]);trace=[0]
        for op in ops:
            if op.mnemonic=='ret':trace.append(0xffffffff)
            elif op.mnemonic=='rep stosd':trace.extend([op.address]*((32 if version==0 else 21)-1)+[op.address+op.size])
            else:trace.append(op.address+op.size)
        traces.append(trace);opslist.append([dict(offset=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops])
    header='static const BYTE Payload57[2][134]={'+','.join('{'+','.join(str(v)for v in b)+'}'for b in units)+'};\n'
    header+='static const DWORD LegalCount57[2]={'+','.join(str(len(v))for v in legal)+'};\n'
    header+='static const DWORD LegalPC57[2][96]={'+','.join('{'+','.join(str(v)for v in row)+'}'for row in legal)+'};\n'
    put(ROOT/'prefix_TF_payload_v57.h',header.encode());b=build(ROOT/'prefix_TF_NT4_v57.c',OUT/'prefix-TF-NT4-lab-r2');emit('prefix-TF-NT4-build.json',b)
    emit('prefix-TF-NT4-predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],header_sha256=sha(ROOT/'prefix_TF_payload_v57.h'),
        NT4_context_binding_sha256=sha(OUT/'context-zero23/NT4-user-context-binding.json'),consumed_context_bytes=204,
        private_units=[dict(version=i,bytes=v.hex(),instructions=opslist[i],expected_TF_PC_trace=traces[i])for i,v in enumerate(units)],
        case_count=16,debug_case_count=8,normal_control_count=8,seeds=[0,1,0x7fffffff,0xffffffff],
        journal='V57TF.BIN',journal_bytes=65536,phases={'43':'reference prefix TF','44':'same-size candidate prefix TF','45':'untimed own normal controls'},
        code_scope='Original initialization prefix through synthetic context construction, followed by own common9byte return epilogue; no memory guard/MM call or full kernel helper',
        actual_NT4_user_dispatch_and_NtContinue_resume=True,ordinary_owned_thread_stack_used=True,private_code_page_write_then_execute_read=True,
        all_events_204byte_OS_context_fields_not_synthetic128byte_PrepareWrite_context=True,
        copied_synthetic128_context_and_source_flags_are_distinct_from_live_CPU_TF=True,
        expected_per_iteration_REP_TF_trace_predeclared_not_waived_on_failure=True,
        optional_single_pre_call_border_event_recorded_separately=True,record_limit900=True,
        prior_DDRAW_and_native_ROM_debug_campaigns_not_replayed=True,
        CPL3_only_no_CPL0_KD_NMI_full_kernel_architecture_or_admission_certificate=True,
        source_links=['https://pdos.csail.mit.edu/6.828/2017/readings/i386/s12_03.htm','https://devblogs.microsoft.com/oldnewthing/20190129-00/?p=100825']))
    print('NT4 owned CPL3 prefixTF bank built:16new cases,204B NT4 OS-context prefix,134B own units,expected eventcounts',[len(t)for t in traces],'no kernel patch',flush=True)

if __name__=='__main__':main()
