from v56_common import *
from prove_compare64_aliases_v56 import PATTERNS
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_WRITE
from unicorn import x86_const as U
import random
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_MEM,X86_REG_EDX

def main():
    proof=read(OUT/'Compare64-alias/summary.json');assert len(proof['patterns'])==4
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=p.OPTIONAL_HEADER.ImageBase;u=Uc(UC_ARCH_X86,UC_MODE_32)
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    snapshot_pcs=[]
    for op in md.disasm(p.get_data(0x3e3ec,50),0x3e3ec):
        if op.mnemonic=='pushfd':break
        if op.mnemonic=='mov'and len(op.operands)==2 and op.operands[1].type==X86_OP_MEM and op.operands[1].mem.base==X86_REG_EDX:snapshot_pcs.append(op.address)
    assert len(snapshot_pcs)==4
    u.mem_map(base,(p.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,p.get_memory_mapped_image())
    stack=0x90000000;stop=0x91000000;objects=0xa0000000
    for a in[stack,stop]:u.mem_map(a,4096)
    u.mem_map(objects,0x3000)
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in names}
    rng=random.Random(0x5664a11a);events=[]
    def hook(uc,access,address,size,value,user):
        if objects<=address<objects+0x3000:events.append((access,address,size,uc.reg_read(U.UC_X86_REG_EIP),bool(uc.reg_read(U.UC_X86_REG_EFLAGS)&0x200)))
    u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,hook);rows=[]
    for label,indexes in PATTERNS:
        counts=dict(cases=128,success=0,failure=0,target_word_writes=0,reads_before_CLI=0)
        for n in range(128):
            physical=[objects+4096*i for i in range(max(indexes)+1)];target,desired,comparand=[physical[i]for i in indexes]
            u.mem_write(stack,b'\xa5'*4096);u.mem_write(objects,b'\x96'*0x3000)
            values=[rng.getrandbits(64)for a in physical]
            if n<32:values=[([0,1,0xffffffff,0x100000000,0x7fffffffffffffff,0xffffffffffffffff][n%6]+i)&0xffffffffffffffff for i in range(len(physical))]
            # Exercise both possible compare outcomes where the alias partition
            # permits them. Equal pointers always share the same physical value.
            if n%2 and indexes[0]!=indexes[2]:values[indexes[2]]=values[indexes[0]]
            for a,value in zip(physical,values):u.mem_write(a,struct.pack('<Q',value))
            old=values[indexes[0]];desired_value=values[indexes[1]];comparand_value=values[indexes[2]]
            sp=stack+0x800;state={k:rng.getrandbits(32)for k in names};state.update(esp=sp,ecx=target,edx=desired);flags=2|(rng.getrandbits(12)&0xed5)
            u.mem_write(sp,struct.pack('<III',stop,comparand,0x55555555));before=bytearray(u.mem_read(stack,4096));data=bytearray(u.mem_read(objects,0x3000))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);events.clear();u.emu_start(base+0x3e3ec,stop,count=80)
            assert u.reg_read(U.UC_X86_REG_EIP)==stop
            expected=dict(state);expected.update(eax=old&0xffffffff,edx=old>>32,ecx=desired_value>>32,esp=sp+12)
            assert all(u.reg_read(regs[k])==expected[k]for k in names),(label,n,'GPR')
            assert u.reg_read(U.UC_X86_REG_EFLAGS)==flags,(label,n,'FLAGS')
            success=old==comparand_value;new=desired_value if success else old
            struct.pack_into('<Q',data,target-objects,new)
            assert bytes(u.mem_read(objects,0x3000))==bytes(data),(label,n,'shared physical memory')
            for off,value in[(-4,state['ebx']),(-8,state['ebp']),(-12,flags)]:struct.pack_into('<I',before,0x800+off,value)
            assert bytes(u.mem_read(stack,4096))==bytes(before),(label,n,'stack residual')
            writes=[e for e in events if e[0]==UC_MEM_WRITE];assert len(writes)==(2 if success else 0)and all(not e[4]for e in writes)
            # Bind snapshots by instruction PC rather than pointer address, since
            # roles intentionally overlap in these tests.
            snapshot=[e for e in events if e[3]-base in snapshot_pcs]
            assert len(snapshot)==4 and all(e[4]==bool(flags&0x200)for e in snapshot)
            counts['success'if success else'failure']+=1;counts['target_word_writes']+=len(writes);counts['reads_before_CLI']+=len(snapshot)
        rows.append(dict(pattern=label,**counts))
    emit('Compare64-alias/independent-byte-oracle.json',dict(cases=512,seed=0x5664a11a,rows=rows,
        proof_sha256=sha(OUT/'Compare64-alias/summary.json'),all_GPR_defined_FLAGS_stack_and_aliased_physical_memory=True,
        snapshots_before_CLI_and_writes_under_IF0_observed=True,snapshot_instruction_RVAs=snapshot_pcs,old_disjoint_cases_not_replayed=True,
        no_native_fault_debug_interrupt_delivery_MP_or_lifetime_certificate=True,no_optimization_admitted=True))
    print('Compare64:512 new equal-pointer alias cases passed; shared physical bytes, full private stack, pre-CLI snapshots and IF0 writes checked',flush=True)

if __name__=='__main__':main()
