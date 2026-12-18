"""New observer action on the existing v55 candidate; no normal/PIT replay.

Models an argument edit after its first read. Unicorn injection is an abstract
debugger intervention, not a claim that Unicorn implements an 80386 #DB handler.
"""
from v56_common import *
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import z3

def run(raw):
    u=Uc(UC_ARCH_X86,UC_MODE_32);code=0x14000;stack=0x80000;data=0x90000;stop=0x15000
    for a in[code,stack,data,stop]:u.mem_map(a,4096)
    u.mem_write(code,raw);u.mem_write(stack,b'\xa5'*4096);u.mem_write(data,struct.pack('<QQ',0,77))
    sp=stack+0x800;before={r:(0x12340000+37*n)&0xffffffff for n,r in enumerate(['eax','ecx','edx','ebx','ebp','esi','edi'])}
    for r,v in before.items():u.reg_write(getattr(U,'UC_X86_REG_'+r.upper()),v)
    u.reg_write(U.UC_X86_REG_ESP,sp);u.reg_write(U.UC_X86_REG_EFLAGS,0x202)
    u.mem_write(sp,struct.pack('<IIQI',stop,data,1,0x55555555))
    assert raw[8:11]==bytes.fromhex('8b4508')
    u.emu_start(code,code+11,count=20);assert u.reg_read(U.UC_X86_REG_EIP)==code+11
    assert u.reg_read(U.UC_X86_REG_EAX)==data and not u.reg_read(U.UC_X86_REG_EFLAGS)&0x200
    # Same logical debugger action in both versions: replace this call's Addend
    # pointer argument after the first argument-load data breakpoint frontier.
    u.mem_write(sp+4,struct.pack('<I',data+8))
    u.emu_start(code+11,stop,count=80);assert u.reg_read(U.UC_X86_REG_EIP)==stop
    values=struct.unpack('<QQ',u.mem_read(data,16))
    return dict(A=values[0],B=values[1],EAX=u.reg_read(U.UC_X86_REG_EAX),EDX=u.reg_read(U.UC_X86_REG_EDX),
        ESP=u.reg_read(U.UC_X86_REG_ESP),EFLAGS=u.reg_read(U.UC_X86_REG_EFLAGS),argument_after=struct.unpack('<I',u.mem_read(sp+4,4))[0])

def main():
    old=read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json')
    original=bytes.fromhex(old['original_bytes']);candidate=bytes.fromhex(old['candidate_bytes'])
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());assert image.get_data(old['source_function_RVA'],len(original))==original
    a=z3.BitVec('Debug_AddLarge_A',64);b=z3.BitVec('Debug_AddLarge_B',64);delta=z3.BitVec('Debug_AddLarge_increment',64)
    result=prove('AddLarge-existing-candidate-argument-intervention',z3.And(a==0,b==77,delta==1),z3.Or(a!=a+delta,a+delta!=b))
    emit('existing-candidates/AddLarge-intervention-math.json',result);assert result['status']=='COUNTEREXAMPLE'
    baseline=run(original);alternative=run(candidate)
    assert (baseline['A'],baseline['B'])==(0,1)and(alternative['A'],alternative['B'])==(1,77)
    assert all(baseline[k]==alternative[k]for k in ['EAX','EDX','ESP','EFLAGS','argument_after'])
    emit('existing-candidates/AddLarge-argument-intervention.json',dict(
        existing_candidate_sha256=sha(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json'),
        source_sha256=sha(REF/'sources/ntoskrnl.exe'),original_sha256=hashlib.sha256(original).hexdigest(),candidate_sha256=hashlib.sha256(candidate).hexdigest(),
        intervention='After first MOV EAX,[EBP+8], change argument pointer A->B; leave EAX unchanged, then resume',
        initial=dict(A=0,B=77,increment=1),reference=baseline,alternative=alternative,
        ordinary_return_GPR_FLAGS_match_but_object_memory_differs=True,mathematical_negative=result,
        new_abstract_intervention_pair_cases=1,not_replay_of_v55_normal_or_PIT_bank=True,
        not_a_native_DB_delivery_or_debugger_integration_certificate=True,
        unchanged_argument_nonintervention_domain_still_has_v55_normal_equivalence=True,
        no_conclusion_that_all_bounded_Performance_R53_domains_are_impossible=True,
        concrete_versioned_debugger_action_mapping_and_consumers_remain_open=True,
        unconditional_substitution_not_admitted=True,no_patch_or_ISO_changed=True))
    print('Existing AddLarge candidate: same argument edit after first read gives A/B=0/1 vs1/77; same returned GPR/FLAGS. New intervention negative preserved.',flush=True)

if __name__=='__main__':main()
