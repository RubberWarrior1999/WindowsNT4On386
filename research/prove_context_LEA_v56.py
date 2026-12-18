"""Hot adapted helper: second LEA after32 STOSD iterations.

Pure modular identity and byte oracle. No system binary replacement/admission.
"""
from v56_common import *
import symbolic_scalar_worker_v56 as e
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random
import z3

def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());original=p.get_data(0xf2c6b,6);compact=bytes.fromhex('8d7f80')
    assert original==bytes.fromhex('8dbd70ffffff')
    assert p.get_data(0xf2c59,6)==original and p.get_data(0xf2c61,7)==bytes.fromhex('b920000000f3ab')
    s=e.State('ContextLEA');pre=z3.And(e.valid_flags(s),s.r['edi']==s.r['ebp']-16)
    class Block:
        def __init__(self,code):self.code=code+b'\xc3'
        def get_data(self,a,n):return self.code[a-0x14000:a-0x14000+n]
    a,_=e.execute(Block(original),0x14000,s);b,_=e.execute(Block(compact),0x14000,s);assert len(a)==len(b)==1
    bad=z3.Or(*[a[0].r[k]!=b[0].r[k]for k in e.REGS],a[0].flags!=b[0].flags,a[0].memory!=b[0].memory,a[0].return_pc!=b[0].return_pc)
    theorem=prove('PrepareWrite-context-LEA-normal',pre,bad);emit('context-LEA/normal-theorem.json',theorem);assert theorem['accepted']
    # Link the REP postcondition separately rather than guessing that EDI is dead.
    bp=z3.BitVec('ContextLEA_BP',32);di=bp-0x90+32*4
    link=prove('PrepareWrite-context-LEA-REP-link',z3.BoolVal(True),di!=bp-16)
    emit('context-LEA/REP-link.json',link);assert link['accepted']
    # A debugger intervention on EDI after REP violates the invariant. Preserve
    # the concrete difference; do not silently redefine a debugger's action.
    edited=z3.BitVec('ContextLEA_edited_DI',32)
    negative=prove('PrepareWrite-context-LEA-EDI-intervention',edited!=bp-16,bp-0x90!=edited-0x80)
    emit('context-LEA/EDI-intervention-negative.json',negative);assert negative['status']=='COUNTEREXAMPLE'
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x14000,0x2000);u.mem_map(0x80000,4096);u.mem_map(0x16000,4096)
    u.mem_write(0x14000,original+b'\xc3');u.mem_write(0x15000,compact+b'\xc3')
    regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in e.REGS};rng=random.Random(0x56c07e57)
    for n in range(512):
        state={k:rng.getrandbits(32)for k in e.REGS};state['esp']=0x80800
        state['ebp']=[0,1,0x7f,0x80,0xffffffff,0x80000000][n%6]if n<128 else rng.getrandbits(32);state['edi']=(state['ebp']-16)&0xffffffff
        flags=2|(rng.getrandbits(12)&0xed5)
        for start in[0x14000,0x15000]:
            u.mem_write(0x80000,b'\xa5'*4096);u.mem_write(state['esp'],struct.pack('<I',0x16000));stack=bytes(u.mem_read(0x80000,4096))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(start,0x16000,count=5)
            expected=dict(state,edi=(state['ebp']-0x90)&0xffffffff,esp=state['esp']+4)
            assert all(u.reg_read(regs[k])==expected[k]for k in e.REGS)and u.reg_read(U.UC_X86_REG_EFLAGS)==flags
            assert bytes(u.mem_read(0x80000,4096))==stack
    emit('context-LEA/independent-byte-oracle.json',dict(cases=512,seed=0x56c07e57,all_GPR_defined_FLAGS_return_and_private_memory=True,entry_invariant='EDI=EBP-16 modulo32',no_fault_debug_or_system_admission=True))
    from kernel_386_v14 import assemble
    prefix=assemble('push ebp;push edi;lea ebp,[ecx+16];mov edi,ecx;',0x14000)
    suffix=assemble('mov eax,edi;pop edi;pop ebp;ret;',0x14000+len(prefix)+len(original))
    put(OUT/'context-LEA/original-window.bin',original);put(OUT/'context-LEA/compact-window.bin',compact)
    put(OUT/'context-LEA/PIT-original.bin',prefix+original+suffix);put(OUT/'context-LEA/PIT-compact.bin',prefix+compact+suffix)
    emit('context-LEA/opportunity.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),RVA=0xf2c6b,original=original.hex(),compact=compact.hex(),
        window_bytes=[6,3],potential_code_bytes=3,normal_theorem=theorem,REP_postcondition=link,intervention_negative=negative,
        known_full_helper_normal_proof_sha256=sha(OUT/'PrepareWrite/fast-normal-contract-r5.json'),
        original_and_compact_each_one_386_LEA_no_data_memory_access_or_flags_write=True,
        nonintervened_REP_completion_required=True,versioned_debugger_actions_instruction_fetch_faults_interior_entries_layout_and_consumers_open=True,
        helper_entry_frequency_not_a_direct_measurement_of_this_window=True,cycles_not_yet_measured=True,
        no_kernel_patch_no_candidate_admission_no_integrated_gain=True))
    print('Context LEA: full normal equality under actual REP invariant;512 new states,3 potential code bytes, EDI-intervention negative retained; timing pending',flush=True)

if __name__=='__main__':main()
