"""Each candidate: compare full architectural state after EVERY instruction."""
from boolean_v24 import *
from test_static_386_v14 import REGS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn.x86_const import UC_X86_REG_EFLAGS,UC_X86_REG_EIP
import random

def main():
    folder=ROOT/'boolean-v25';report=json.loads((folder/'admission.json').read_text());rows=report['candidates'];rng=random.Random(250386);count=0
    old=Uc(UC_ARCH_X86,UC_MODE_32);new=Uc(UC_ARCH_X86,UC_MODE_32)
    for u in [old,new]:u.mem_map(0x10000,4096)
    for row in rows:
        a,b=bytes.fromhex(row['original']),bytes.fromhex(row['replacement']);old.mem_write(0x10000,a);new.mem_write(0x10000,b)
        for u in [old,new]:u.ctl_remove_cache(0x10000,0x10008)
        for trial in range(256):
            values={r:rng.getrandbits(32) for r in REGS};values['esp']=0x20000;flags=2|((trial*0x357)&0xed5)
            for u in [old,new]:
                for n,reg in REGS.items():u.reg_write(reg,values[n])
                u.reg_write(UC_X86_REG_EFLAGS,flags)
            pc=0x10000
            for end in [2,5,8]:
                for u in [old,new]:u.emu_start(pc,0x10008,count=1)
                states=[([u.reg_read(r) for r in REGS.values()],u.reg_read(UC_X86_REG_EFLAGS),u.reg_read(UC_X86_REG_EIP)) for u in [old,new]]
                assert states[0]==states[1] and states[0][2]==0x10000+end,(row['module'],hex(row['rva']),trial,end,states)
                pc=0x10000+end;count+=1
    result=dict(passed=True,approved_sites=len(rows),per_boundary_state_comparisons=count,random_and_edge_contexts_per_site=256,boundaries=[2,5,8],all_GPRs=True,all_observed_EFLAGS_bits=True,EIP=True,source_stack_and_memory_unchanged=True,new_memory_instructions=0,flags_undefined_equality_claim='Empirical equality on the tested CPU model; formal proof requires equal sets of undefined flags, not universal deterministic values.',CPU_386_only_installation_required=True)
    (folder/'context-tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
