from v56_common import *
from kernel_386_v14 import assemble
import symbolic_scalar_prefix_v56 as e
from formal_guard_v56 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
from unicorn import x86_const as U
import random,z3

def main():
    assert read(OUT/'fast-PFN/full-normal-contract.json')['staged_not_loaded']
    def body(mask,address):return assemble('pushfd;push edx;mov edx,ecx;'+('and edx,0xfffff000;'if mask else'')+'sub edx,0x100000;cmp edx,0x1f00000;jb allowed;add edx,0x100000;cmp edx,0xa0000;jae rejected;allowed:mov eax,1;jmp done;rejected:xor eax,eax;done:pop edx;popfd;ret;',address)
    bodies=[body(True,0x14400),body(False,0x14600)]
    proofs=[]
    for variant,raw in enumerate(bodies):
        at=0x14400+variant*0x200
        class Block:
            def get_data(self,a,n):return raw[a-at:a-at+n]
        s=e.State('PfnComponent'+str(variant));sp=s.r['esp'];pre=z3.And(e.valid_flags(s),z3.UGE(sp,0x10000),z3.ULE(sp,0xfffe0000))
        s.condition=pre;paths,_=e.execute(Block(),at,s);pfn=s.r['ecx']&e.bv(0xfffff000)
        valid=z3.Or(z3.ULT(pfn,0xa0000),z3.And(z3.UGE(pfn,0x100000),z3.ULT(pfn,0x2000000)))
        spec=e.store(e.store(s.memory,sp-4,s.flags,4),sp-8,s.r['edx'],4);expected=dict(s.r,eax=z3.If(valid,e.bv(1),e.bv(0)),esp=sp+4)
        for index,out in enumerate(paths):
            q=prove('PFN-no-mask-component-'+str(variant)+'-'+str(index),out.condition,z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=s.flags,out.return_pc!=e.load(s.memory,sp,4),out.memory!=spec),timeout_ms=30000)
            emit('fast-PFN/component-'+str(variant)+'-path-'+str(index)+'.json',q);assert q['accepted'];proofs.append(q)
    u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x14000,0x3000);u.mem_map(0x80000,4096)
    for at,raw in zip([0x14400,0x14600],bodies):u.mem_write(at,raw)
    regs={k:getattr(U,'UC_X86_REG_'+k.upper())for k in e.REGS};rng=random.Random(0x56fa17e)
    for n in range(256):
        pfn=[0,0x9f000,0xa0000,0xff000,0x100000,0x1fff000,0x2000000,0xfffff000][n%8];low=[0,1,3,5,7,0x80,0x200,0xfff][(n//8)%8]if n<64 else rng.randrange(4096)
        state={k:rng.getrandbits(32)for k in e.REGS};state.update(esp=0x80800,ecx=pfn|low);flags=2|(rng.getrandbits(12)&0xed5)
        valid=pfn<0xa0000 or 0x100000<=pfn<0x2000000
        for at in[0x14400,0x14600]:
            u.mem_write(0x80000,b'\xa5'*4096);u.mem_write(state['esp'],struct.pack('<I',0x16000));before=bytearray(u.mem_read(0x80000,4096))
            for k,reg in regs.items():u.reg_write(reg,state[k])
            u.reg_write(U.UC_X86_REG_EFLAGS,flags);u.emu_start(at,0x16000,count=30);expected=dict(state,eax=int(valid),esp=state['esp']+4)
            assert all(u.reg_read(regs[k])==expected[k]for k in e.REGS)and u.reg_read(U.UC_X86_REG_EFLAGS)==flags
            struct.pack_into('<I',before,0x7fc,flags);struct.pack_into('<I',before,0x7f8,state['edx']);assert bytes(u.mem_read(0x80000,4096))==bytes(before)
    put(OUT/'fast-PFN/PIT-original.bin',bodies[0]);put(OUT/'fast-PFN/PIT-candidate.bin',bodies[1])
    emit('fast-PFN/component-qualification.json',dict(cases=256,seed=0x56fa17e,proofs=proofs,all_GPR_FLAGS_return_and_private_memory=True,
        original_sha256=sha(OUT/'fast-PFN/PIT-original.bin'),candidate_sha256=sha(OUT/'fast-PFN/PIT-candidate.bin'),source_function_relation='Classification branch and original service restore obligations represented; timing component only',no_system_admission=True))
    s=(ROOT/'context_LEA_PIT_v56.py').read_text().replace('LEA-context-PIT','native-math-PIT-r2').replace('for case in range(1):','for case in range(2):').replace('len(rows)==384','len(rows)==768')
    s=s.replace('seed=[0,0x80,0xffffffff,0x80000000][group%4]', 'seed=([0,0x80,0xffffffff,0x80000000]if case==0 else[0x9f007,0xa0007,0x100007,0x2000007])[group%4]')
    s=s.replace('functions=[(0x14000,original),(0x14200,word)]',"functions=[(0x14000,original),(0x14200,word),(0x14400,(OUT/'fast-PFN/PIT-original.bin').read_bytes()),(0x14600,(OUT/'fast-PFN/PIT-candidate.bin').read_bytes())]")
    s=s.replace("case_names=['PrepareWrite context-base LEA reuse']","case_names=['PrepareWrite context-base LEA reuse','Private fast CAS redundant PFN register mask']")
    s=s.replace('0x56b30001','0x56b40001').replace('0x56b3d00d','0x56b4d00d').replace('5603072','5604096')
    put(ROOT/'native_math_PIT_r2_v56.py',s.encode())
    a=(ROOT/'analyze_context_LEA_PIT_v56.py').read_text().replace('LEA-context-PIT','native-math-PIT-r2').replace('0x56b3d00d','0x56b4d00d').replace('for case in range(1):','for case in range(2):')
    a=a.replace("assert row[4:7]==[((spec['seed']-128)*n)&0xffffffff,0,spec['seed']]", "pfn=spec['seed']&0xfffff000\n        wanted=((spec['seed']-128)*n)&0xffffffff if case==0 else n*int(pfn<0xa0000 or 0x100000<=pfn<0x2000000)\n        assert row[4:7]==[wanted,0,spec['seed']]")
    put(ROOT/'analyze_native_math_PIT_r2_v56.py',a.encode())
    parent=read(OUT/'LEA-context-PIT/byte-qualification-link.json');assert parent['passed']
    emit('native-math-PIT-r2/byte-qualification-link.json',dict(passed=True,unchanged_LEA_bytes_and_qualification_reused_sha256=sha(OUT/'LEA-context-PIT/byte-qualification-link.json'),
        PFN_component_qualification_sha256=sha(OUT/'fast-PFN/component-qualification.json'),new_PFN_cases=256,LEA_qualification_not_replayed=True))
    emit('native-math-PIT-r2/revision-lineage.json',dict(parent_unexecuted_plan_sha256=sha(OUT/'LEA-context-PIT/predeclared.json'),
        reason='Add active private fast-service PFN hypothesis after full normal proof; only new component timings',
        preferred_new_samples=768,old384sample_plan_not_executed=True,old1152and1536samples_not_replayed=True,
        precision_clock_gates_and_ABBA_BAAB_AA_BB_unchanged=True,no_new_coordinator=True,no_candidate_admission=True))
    print('Preferred new native-math PIT r2 prepared:2new component cases,768samples;256 PFN states/6proofs, LEA qualification reused',flush=True)

if __name__=='__main__':main()
