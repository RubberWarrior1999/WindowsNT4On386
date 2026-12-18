"""Review new optional-CD CAS loops and exercise real atomic loop bytes."""
from pathlib import Path
import json,struct,sys,collections,random
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
import audit_atomic_folds as fold
from static_386_liveness import proof
OUT=ROOT/'reports/cas-expanded-v21'
CODE=0x60000000;DATA=0x71000000;STACK=0x72008000
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,
      'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI,'ebp':UC_X86_REG_EBP,'esp':UC_X86_REG_ESP}
EDGES=[0,1,2,0x7fffffff,0x80000000,0xffffffff,0xa5a5a5a5,0x5a5a5a5a]


def semantic(p,item,row):
    start=row['loop_start'];end=row['loop_end'];code=p.get_data(start,end-start)
    reg=item.reg_name(item.operands[1].reg);op=item.operands[0];mem=op.mem
    assert not mem.index and not mem.segment and op.size==4
    address=(mem.disp&0xffffffff) if not mem.base else DATA
    base=item.reg_name(mem.base) if mem.base else None
    locked=0xf0 in item.prefix
    if row['replacement']=='XCHG':
        assert reg=='edx' and base=='ecx'
        alternate='mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax;'
    else:
        assert row['replacement']=='AND' and row['argument']=='edx' and base is None
        alternate=f'lock and dword ptr [{address:#x}],edx;'
    alt=bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(alternate,addr=CODE)[0])
    counts=0;injections=0
    original_ins=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(code,CODE))
    original_cas=next(x.address for x in original_ins if x.mnemonic.removeprefix('lock ')=='cmpxchg')
    alt_op=next(x.address for x in Cs(CS_ARCH_X86,CS_MODE_32).disasm(alt,CODE)
                if x.mnemonic.startswith('lock ') or x.mnemonic=='xchg')
    rng=random.Random(item.address)
    for old in EDGES:
        for desired in EDGES:
            for changed in [None,0xdeadbeef,0]:
                results=[]
                for which,payload,point in [('original',code,original_cas),('alternate',alt,alt_op)]:
                    u=Uc(UC_ARCH_X86,UC_MODE_32)
                    for at,size in [(CODE,4096),(address&~4095,8192),(STACK-0x8000,0x10000)]:u.mem_map(at,size)
                    u.mem_write(CODE,payload);u.mem_write(address,struct.pack('<I',old))
                    values={n:rng.getrandbits(32) for n in REGS};values.update(eax=old,edx=desired,esp=STACK)
                    if base:values[base]=(address-mem.disp)&0xffffffff
                    # All relevant registers are made equal before each variant.
                    for n,r in REGS.items():u.reg_write(r,values.get(n,0x12345678) if n in ['eax','edx','esp',base] else 0x12345678)
                    u.reg_write(UC_X86_REG_EFLAGS,0x202)
                    injected=[False]
                    def hook(cpu,pc,size,data):
                        if pc==point and changed is not None and not injected[0]:
                            cpu.mem_write(address,struct.pack('<I',changed));injected[0]=True
                    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(CODE,CODE+len(payload),count=100)
                    assert u.reg_read(UC_X86_REG_EIP)==CODE+len(payload)
                    results.append(dict(memory=bytes(u.mem_read(address,4)),
                        registers={n:u.reg_read(r) for n,r in REGS.items()},flags=u.reg_read(UC_X86_REG_EFLAGS)))
                assert results[0]['memory']==results[1]['memory']
                compare=set(REGS)-({'eax','ecx'} if row['replacement']=='AND' else set())
                assert all(results[0]['registers'][n]==results[1]['registers'][n] for n in compare)
                if row['replacement']=='XCHG':assert results[0]['flags']==results[1]['flags']
                counts+=1;injections+=changed is not None
    return dict(passed=True,cases=counts,concurrent_replacements=injections,original_bytes=code.hex(),
                prototype_bytes=alt.hex(),prototype_assembly=alternate,locked_original=locked,
                scope='Instruction/loop semantics on resident ordinary RAM. This is not a patched driver or hardware validation.')


def main():
    source=OUT/'review.json'
    if not source.exists():source=OUT/'progress.json'
    report=json.loads(source.read_text())
    old=json.loads((ROOT/'reports/cas-bit-v20/review.json').read_text())
    known_names={x['module'].rsplit('/',1)[-1].lower() for x in old['all_sites']}
    rows=[]
    for path in sorted((OUT/'candidates').iterdir()):
        name=path.name[65:]
        if name in known_names:continue
        p=pefile.PE(data=path.read_bytes());d,protected,excluded=fold.decode(p)
        for at,i in d.items():
            if i.mnemonic.removeprefix('lock ')!='cmpxchg':continue
            row=fold.cas_loop(i,d,protected)
            if row.get('replacement') not in ['AND','XCHG','INC','DEC','ADD','SUB','OR','XOR','NOT','NEG']:continue
            row.update(module=name,source_sha256=path.name[:64],rva=hex(at),
                       memory_width=i.operands[0].size,candidate_file=str(path))
            if row['replacement']=='XCHG':
                row['interior_entries']=[hex(x) for x in protected if row['loop_start']<x<row['loop_end']]
                row['source_invariant']=i.reg_name(i.operands[1].reg) not in ['eax',i.reg_name(i.operands[0].mem.base)]
                row['proof_scope']='Whole unconditional retry loop; EAX old value and success CMP flags are preserved.'
            else:
                row['flags_dead']=fold.flags_dead(d,row['loop_end'],['OF','SF','ZF','AF','PF','CF'])
                row['proof_scope']='Commutative AND mask; EAX and ECX overwritten before use; next AND overwrites arithmetic flags.'
            row['semantic_tests']=semantic(p,i,row)
            row['integrated']=False
            row['integration_requirements']='Separate CPU selector, native >=486 branch, PE/relocation review, paging/fault contract and guest validation are required.'
            rows.append(row)
            print(name,hex(at),row['replacement'],row['status'],row['semantic_tests']['cases'],flush=True)
    result=dict(search_complete=report.get('complete',False),reviewed_optional_modules=len({x['module'] for x in rows}),
                candidates=rows,total=len(rows),counts=dict(collections.Counter(x['replacement'] for x in rows)),
                semantic_cases=sum(x['semantic_tests']['cases'] for x in rows),
                concurrency_cases=sum(x['semantic_tests']['concurrent_replacements'] for x in rows),
                integrated=False,limits='Candidates are not installed by this search. Linear decoding is checked against local rooted edges; full device workloads remain untested.')
    (OUT/'new-candidates-reviewed.json').write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='candidates'},indent=2),flush=True)


if __name__=='__main__':main()
