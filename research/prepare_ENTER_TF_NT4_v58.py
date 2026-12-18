"""New ENTER20-only CPL3 controls and TF cases; old original controls reused."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    assert resumption_verified();budget(10_000_000)
    old_normal=PARENT/'prefix-TF386-r1-analysis.json';old_tf=PARENT/'prefix-TF386-r2-analysis.json'
    normals=[c for c in read(old_normal)['cases']if not c['debug']and c['version']==0]
    tfs=[c for c in read(old_tf)['cases']if c['version']==0]
    assert len(normals)==len(tfs)==4 and all(c['passed']for c in normals+tfs)
    originals=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    candidate=(PARENT/'context-enter20/candidate-helper.bin').read_bytes()
    units=[b[:125]+bytes.fromhex('5f5e5b89ec5dc21000')for b in [originals,candidate]]
    md=Cs(CS_ARCH_X86,CS_MODE_32);legal=[];traces=[];opslist=[]
    for version,unit in enumerate(units):
        ops=list(md.disasm(unit,0));assert sum(i.size for i in ops)==134
        legal.append([i.address for i in ops]);trace=[0]
        for op in ops:
            if op.mnemonic=='ret':trace.append(0xffffffff)
            elif op.mnemonic=='rep stosd':trace.extend([op.address]*((32 if version==0 else 15)-1)+[op.address+op.size])
            else:trace.append(op.address+op.size)
        traces.append(trace);opslist.append([dict(offset=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops])
    priorplan=read(PARENT/'prefix-TF-NT4-rearm-predeclared.json')
    assert units[0].hex()==priorplan['private_units'][0]['bytes']and traces[0]==priorplan['private_units'][0]['expected_TF_PC_trace']
    header='static const BYTE Payload58[2][134]={'+','.join('{'+','.join(str(v)for v in b)+'}'for b in units)+'};\n'
    header+='static const DWORD LegalCount58[2]={'+','.join(str(len(v))for v in legal)+'};\n'
    header+='static const DWORD LegalPC58[2][96]={'+','.join('{'+','.join(str(v)for v in row)+'}'for row in legal)+'};\n'
    put(ROOT/'ENTER_TF_payload_v58.h',header.encode())
    c=(ROOT/'prefix_TF_NT4_rearm_v57.c').read_text().replace('57','58').replace('prefix_TF_payload_v58.h','ENTER_TF_payload_v58.h')
    c=c.replace('debug=1;debug<2','debug=0;debug<2').replace('version=0;version<2','version=1;version<2')
    c=c.replace('V58TF3.BIN','V58ENT.BIN').replace('debug?43+version:45','debug?51+version:53')
    put(ROOT/'ENTER_TF_NT4_v58.c',c.encode())
    builder=(ROOT/'build_guest_v57.py').read_text().replace('from v57_common import *','from v58_common import *')
    put(ROOT/'build_guest_v58.py',builder.encode())
    from build_guest_v58 import build
    b=build(ROOT/'ENTER_TF_NT4_v58.c',OUT/'ENTER-TF-NT4-lab-r1')
    emit('ENTER-TF-NT4-predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        header_sha256=sha(ROOT/'ENTER_TF_payload_v58.h'),builder_sha256=sha(ROOT/'build_guest_v58.py'),
        consumed_context_binding_sha256=sha(PARENT/'context-zero23/NT4-user-context-binding.json'),consumed_context_bytes=204,
        private_units=[dict(version=i,bytes=v.hex(),instructions=opslist[i],expected_TF_PC_trace=traces[i])for i,v in enumerate(units)],
        case_count=8,debug_case_count=4,normal_control_count=4,versions_executed=[1],seeds=[0,1,0x7fffffff,0xffffffff],
        expected_case_ids=[1,3,5,7,9,11,13,15],journal='V58ENT.BIN',journal_bytes=65536,record_limit900=True,
        reference_normal_reused_sha256=sha(old_normal),reference_TF_reused_sha256=sha(old_tf),
        original_reference_bytes_and_trace_equal_to_prior_plan=True,reference_cases_not_replayed=True,
        new_obligation='Actual NT4 #DB/NtContinue continuity with ENTER20 prefix and fewer REP stores, rather than transferring zero23 debug results.',
        REP_offset=33,REP_count=15,private_normal_controls_new_candidate_only=True,
        code_scope='Own134B CPL3 prefix through context initialization and own9B epilogue; not full MM helper or kernel patch',
        TF_explicitly_rearmed_after_original_NT4_dispatch=True,expected_path_predeclared_before_guest_execution=True,
        no_CPL0_KD_NMI_full_helper_or_admission_certificate=True))
    print('ENTER20 new NT4 prefix bank built8candidate-only cases; prior original normal/TF controls reused by hash; expected steps',len(traces[1]),flush=True)

if __name__=='__main__':main()
