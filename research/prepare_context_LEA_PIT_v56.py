from v56_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random

def main():
    opportunity=read(OUT/'context-LEA/opportunity.json');assert opportunity['normal_theorem']['accepted']and opportunity['REP_postcondition']['accepted']
    bodies=[(OUT/'context-LEA'/name).read_bytes()for name in ['PIT-original.bin','PIT-compact.bin']]
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x14000,0x3000);u.mem_map(0x80000,4096)
    for at,data in zip([0x14000,0x14200],bodies):u.mem_write(at,data)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names};rng=random.Random(0x56ceab01)
    for n in range(64):
        state={k:rng.getrandbits(32)for k in names};state.update(esp=0x80800,ecx=[0,0x80,0xffffffff,0x80000000][n%4]);flags=2|(rng.getrandbits(12)&0xed5)
        for at in[0x14000,0x14200]:
            u.mem_write(0x80000,b'\xa5'*4096);u.mem_write(state['esp'],struct.pack('<I',0x16000));before=bytearray(u.mem_read(0x80000,4096))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(at,0x16000,count=20)
            expected=dict(state,eax=(state['ecx']-128)&0xffffffff,esp=state['esp']+4)
            assert all(u.reg_read(regs[k])==expected[k]for k in names)and u.reg_read(U.UC_X86_REG_EFLAGS)==flags
            struct.pack_into('<I',before,0x7fc,state['ebp']);struct.pack_into('<I',before,0x7f8,state['edi'])
            assert bytes(u.mem_read(0x80000,4096))==bytes(before)
    emit('LEA-context-PIT/byte-qualification-link.json',dict(passed=True,wrapper_pair_cases=64,seed=0x56ceab01,
        normal_window_pair_cases=512,normal_oracle_sha256=sha(OUT/'context-LEA/independent-byte-oracle.json'),
        original_sha256=sha(OUT/'context-LEA/PIT-original.bin'),compact_sha256=sha(OUT/'context-LEA/PIT-compact.bin'),
        full_GPR_FLAGS_return_and_private_stack_checked=True,no_system_admission=True))
    s=(ROOT/'flags_pit_r2_v56.py').read_text().replace('FLAGS-PIT-r2','LEA-context-PIT').replace('for case in range(4):','for case in range(1):').replace('len(rows)==1536','len(rows)==384')
    s=s.replace("original=(OUT/'PFN-word/original-block.bin').read_bytes();word=(OUT/'PFN-word/word-block.bin').read_bytes()", "original=(OUT/'context-LEA/PIT-original.bin').read_bytes();word=(OUT/'context-LEA/PIT-compact.bin').read_bytes()")
    s=s.replace('[0x1f9067,0x2000067,0xa0067,0x80067]','[0,0x80,0xffffffff,0x80000000]')
    start=s.index("    full=assemble(");end=s.index("    code=f'''",start);s=s[:start]+s[end:]
    start=s.index('    functions=[');end=s.index('\n',start);s=s[:start]+'    functions=[(0x14000,original),(0x14200,word)]'+s[end:]
    start=s.index('case_names=[');end=s.index('],',start)+1;s=s[:start]+"case_names=['PrepareWrite context-base LEA reuse']"+s[end:]
    s=s.replace('0x56f20001','0x56b30001').replace('0x56f2d00d','0x56b3d00d')
    s=s.replace('5601024','5603072').replace("low_flags_case_AH_dead_after_SAHF=True,low_flags_case_OF_not_promised=True,", "actual_REP_postcondition_required=True,all_FLAGS_preserved_in_normal_window=True,")
    s=s.replace('def run(name):','def run_locked(name):').replace("assert not LOCK.exists()and experiment_window_open();budget(12_000_000)", "assert LOCK.read_text()==str(os.getpid())and experiment_window_open();budget(50_000_000)")
    old="""    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:
        sys.argv=[sys.argv[0],'rom','150']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('FLAGS-PIT-immediate-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x56b3d00d',cpu_label='v56-FLAGS-PIT')
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()"""
    new="""    sys.argv=[sys.argv[0],'rom','150']
    with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
        require_idle('Context-LEA-PIT-immediate-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x56b3d00d',cpu_label='v56-Context-LEA-PIT')"""
    assert old in s;s=s.replace(old,new)
    wrapper="""
def run(name):
    state=read(OUT/'Try-assist386-r1-resource-wait.json')['state']
    assert state not in ['WAITING_RESOURCE','STARTING','RUNNING'],'Do not compete with the single queued Try job'
    assert datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(minutes=5)
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:run_locked(name)
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()

"""
    s=s.replace("if __name__=='__main__':",wrapper+"if __name__=='__main__':")
    put(ROOT/'context_LEA_PIT_v56.py',s.encode())
    a=(ROOT/'analyze_FLAGS_PIT_r2_v56.py').read_text().replace('FLAGS-PIT-r2','LEA-context-PIT').replace('0x56f2d00d','0x56b3d00d').replace('range(4)','range(1)')
    a=a.replace("assert row[4:7]==([((spec['seed']&0xfffff000)*n)&0xffffffff,0,spec['seed']]if case==0 else[n*(n+1)//2,n,spec['seed']])", "assert row[4:7]==[((spec['seed']-128)*n)&0xffffffff,0,spec['seed']]")
    a=a.replace('flags_only_domains_not_unconditional_native_substitutions=True','REP_invariant_domain_not_unconditional_system_substitution=True')
    put(ROOT/'analyze_context_LEA_PIT_v56.py',a.encode())
    emit('LEA-context-PIT/method-lineage.json',dict(parent_PIT_driver_sha256=sha(ROOT/'flags_pit_r2_v56.py'),parent_analyzer_sha256=sha(ROOT/'analyze_FLAGS_PIT_r2_v56.py'),
        new_only_one_case384samples=True,old_1536_and1152_samples_not_replayed=True,precision_and_clock_gates_unchanged=True,
        new_checksum='n*(seed-128) modulo32; EDX0, ECXseed',shared_lock_before_run_preparation=True,
        no_new_coordinator_started=True,run_only_after_Try_job_terminal=True,no_kernel_bytes_changed=True))
    print('New context-LEA PIT wrappers qualified64cases; one-case384sample driver prepared, gates unchanged, no VM launched',flush=True)

if __name__=='__main__':main()
