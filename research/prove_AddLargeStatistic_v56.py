from v56_common import *
from symbolic_native_v55 import State,execute,bv,store,load,disjoint,valid_flags,parity,REGS
from formal_guard_v56 import prove
import z3,random
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());rva=0x3e2a0;raw=image.get_data(rva,7)
    assert raw==bytes.fromhex('011183510400c3')
    assert raw==pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes()).get_data(rva,7)
    s=State('AddLargeStatistic');sp=s.r['esp'];target=s.r['ecx'];inc=s.r['edx'];old=z3.BitVec('Statistic_old64',64)
    s.memory=store(s.memory,target,old,8)
    pre=z3.And(valid_flags(s),z3.UGE(sp,bv(0x80010000)),z3.ULE(sp,bv(0xffff0000)),(sp&3)==0,
        z3.UGE(target,bv(0x10000)),z3.ULE(target,bv(0xfffe0000)),(target&7)==0,disjoint(target,8,sp-64,128))
    paths,ops=execute(image,rva,s);assert len(paths)==1;out=paths[0]
    lo=z3.Extract(31,0,old);hi=z3.Extract(63,32,old);lowwide=z3.ZeroExt(1,lo)+z3.ZeroExt(1,inc)
    carry=z3.Extract(32,32,lowwide);new=old+z3.ZeroExt(32,inc);newhi=z3.Extract(63,32,new)
    highwide=z3.ZeroExt(1,hi)+z3.ZeroExt(32,carry)
    facts=dict(CF=z3.Extract(32,32,highwide)==1,PF=parity(newhi),
        AF=z3.UGE(z3.ZeroExt(1,z3.Extract(3,0,hi))+z3.ZeroExt(4,carry),bv(16,5)),
        ZF=newhi==0,SF=z3.Extract(31,31,newhi)==1,
        OF=z3.And(hi==bv(0x7fffffff),carry==1))
    flags=s.flags&bv(~0x8d5)
    for name,bit in [('CF',0),('PF',2),('AF',4),('ZF',6),('SF',7),('OF',11)]:flags=flags|z3.If(facts[name],bv(1<<bit),bv(0))
    expected=dict(s.r);expected['esp']=sp+4
    proof=prove('AddLargeStatistic-UP-normal-all-GPR-flags-memory',z3.And(pre,out.condition),
        z3.Or(*[out.r[k]!=expected[k]for k in REGS],out.flags!=flags,
            out.memory!=store(s.memory,target,new,8),out.return_pc!=load(s.memory,sp,4)),timeout_ms=30000)
    emit('native-contracts/AddLargeStatistic-UP-normal.json',dict(source_sha256=sha(REF/'sources/ntoskrnl.exe'),RVA=rva,bytes=raw.hex(),
        relation=proof,all_GPR_flags_memory_return=True,defined_flags_from_high_ADC_not_full64_result=True,
        normal_domain=str(pre),no_IRQ_exclusion_or_atomic64_read_implied=True,MP_contract_not_inferred=True,new_admission=False))
    assert proof['accepted']
    rng=random.Random(0x560001);u=Uc(UC_ARCH_X86,UC_MODE_32);base=0x10000;stack=0x20000;data=0x30000;stop=0x40000
    for at in[base,stack,data,stop]:u.mem_map(at,0x1000)
    u.mem_write(base,raw);regnames=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];registers=[getattr(U,'UC_X86_REG_'+n.upper())for n in regnames]
    for n in range(512):
        low=[0,1,0x7fffffff,0xffffffff][n%4]if n<128 else rng.getrandbits(32)
        high=[0,0xf,0x7fffffff,0xffffffff][(n//4)%4]if n<128 else rng.getrandbits(32)
        d=[0,1,0x7fffffff,0xffffffff][(n//16)%4]if n<128 else rng.getrandbits(32)
        before={k:rng.getrandbits(32)for k in regnames};before.update(ecx=data,edx=d,esp=stack+0x800)
        f=2|(rng.getrandbits(12)&0xed5);u.mem_write(data,struct.pack('<II',low,high));u.mem_write(before['esp'],struct.pack('<I',stop))
        for k,r in zip(regnames,registers):u.reg_write(r,before[k])
        u.reg_write(U.UC_X86_REG_EFLAGS,f);u.emu_start(base,stop,count=10)
        carry_value=(low+d)>>32;h=high+carry_value;res=h&0xffffffff
        ef=(f&~0x8d5)|(h>>32)|(4 if(res&255).bit_count()%2==0 else 0)|(16 if(high&15)+carry_value>=16 else 0)|(64 if res==0 else 0)|(128 if res>>31 else 0)|(2048 if high==0x7fffffff and carry_value else 0)
        expected=dict(before);expected['esp']+=4
        assert all(u.reg_read(r)==expected[k]for k,r in zip(regnames,registers))
        assert u.reg_read(U.UC_X86_REG_EFLAGS)==ef
        assert bytes(u.mem_read(data,8))==struct.pack('<Q',(((high<<32)|low)+d)&0xffffffffffffffff)
    emit('native-contracts/AddLargeStatistic-independent-oracle.json',dict(cases=512,seed=0x560001,all_GPR_defined_flags_data=True,
        source_bytes_sha256=hashlib.sha256(raw).hexdigest(),not_a_physical_386_or_fault_certificate=True,new_admission=False))
    emit('native-contracts/AddLargeStatistic-torn-read-example.json',dict(old='00000000ffffffff',increment=1,
        after_low_ADD_before_high_ADC='0000000000000000',final='0000000100000000',
        source_has_no_CLI_or_LOCK=True,example_not_proof_of_all_callers_or_OS_scheduling=True,
        adding_CLI_or_LOCK_would_change_original_contract_and_cost=True))
    print('AddLargeStatistic: full normal relation and512 independent states; high-word FLAGS and torn-read limitation explicit')

if __name__=='__main__':main()
