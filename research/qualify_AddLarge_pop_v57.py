from v57_common import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE
from unicorn import x86_const as U
import random


def main():
    plan=read(OUT/'AddLarge-pop/predeclared.json');bodies=[bytes.fromhex(plan[k])for k in ['original_bytes','candidate_bytes']]
    seed=0x57add043;emit('AddLarge-pop/byte-plan-r2.json',dict(time_UTC=utcnow(),random_seed=seed,cases128=True,new_candidate_not_previous_reload_elimination=True,
        checks='Independent64bit modular addition, full8GPR/FLAGS/private stack/target/ordered successful data accesses',source_sha256=sha(Path(__file__))))
    rng=random.Random(seed);rows=[];base=0x8013e428;sp=0x90000800;target=0x400800;stop=0x91000000
    machines=[];events=[]
    for body in bodies:
        u=Uc(UC_ARCH_X86,UC_MODE_32)
        for a in [base&~4095,sp&~4095,target&~4095,stop]:u.mem_map(a,4096)
        u.mem_write(base,body);u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,lambda u,kind,addr,size,val,data:events.append((kind,addr,size,val if kind==17 else bytes(u.mem_read(addr,size)).hex())));machines.append(u)
    for case in range(128):
        old=[0,1,0xffffffff,0x7fffffffffffffff,0x8000000000000000,0xffffffffffffffff,rng.getrandbits(64),rng.getrandbits(64)][case%8]
        increment=[1,0xffffffffffffffff,0x100000000,0x80000000,rng.getrandbits(64)][case%5];total=(old+increment)&0xffffffffffffffff
        state={r:rng.getrandbits(32)for r in ['eax','ecx','edx','ebx','esp','ebp','esi','edi']};state['esp']=sp;flags=2|(rng.getrandbits(12)&0xcd5)
        a=(sp-4)&0xffffffff;b=8;v=(a-b)&0xffffffff
        arithmetic=int(a<b)|(int((v&255).bit_count()%2==0)<<2)|((a^b^v)&16)|(int(v==0)<<6)|((v&0x80000000)>>24)|(((a^b)&(a^v)&0x80000000)>>20)
        expected_flags=(flags&~0x8d5)|arithmetic
        expected=dict(state,eax=old&0xffffffff,edx=old>>32,ecx=total&0xffffffff,esp=sp+20);observed=[]
        for u in machines:
            u.mem_write(sp&~4095,b'\xa5'*4096);u.mem_write(target&~4095,b'\x96'*4096);u.mem_write(target,struct.pack('<Q',old));u.mem_write(sp,struct.pack('<5I',stop,target,increment&0xffffffff,increment>>32,0x11223344))
            for r,value in state.items():u.reg_write(getattr(U,'UC_X86_REG_'+r.upper()),value)
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);events.clear();u.emu_start(base,stop,count=80)
            regs={r:u.reg_read(getattr(U,'UC_X86_REG_'+r.upper()))for r in state};actualflags=u.reg_read(U.UC_X86_REG_EFLAGS)
            assert regs==expected and actualflags==expected_flags and bytes(u.mem_read(target,8))==struct.pack('<Q',total)
            observed.append((regs,actualflags,bytes(u.mem_read(sp&~4095,4096)),bytes(u.mem_read(target&~4095,4096)),list(events)))
        assert observed[0]==observed[1]
        rows.append(dict(case=case,old=old,increment=increment,result=total,entry_FLAGS=flags,returned_FLAGS=expected_flags,data_events=len(observed[0][-1]),full_state_and_ordered_accesses_equal=True))
    emit('AddLarge-pop/byte-results.json',dict(time_UTC=utcnow(),cases=rows,passed=True,case_count128=True,source_plan_sha256=sha(OUT/'AddLarge-pop/byte-plan-r2.json'),
        all8_GPR_FLAGS_4096byte_stack_4096byte_target_and_ordered_data_events=True,arithmetic_oracle_independent_of_instruction_emulator=True,
        no_actual_CPU_pagewalk_fault_debug_NMI_lifetime_or_system_admission=True))
    print('AddLarge new POP epilogue128new full-function paired cases pass:64bit arithmetic,8GPR,FLAGS,full private memory and ordered data events',flush=True)


if __name__=='__main__':main()
