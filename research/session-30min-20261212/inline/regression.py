"""Compare exact original, direct-only and mask-fold variants to the selected entry.
No guest boot. External instruction emulator is for differential testing only.
"""
from inline_inventory import *
import z3,unicorn,random
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
from unicorn.x86_const import *

def prove():
    a,b=z3.BitVecs('a b',32)
    folded=z3.Concat(z3.Extract(31,16,a),z3.Extract(15,8,a)&127,z3.Extract(7,0,a))
    original=a&0xffff7fff
    def sf(x):return x<0
    def pf(x):
        y=z3.BoolVal(True)
        for n in range(8):y=z3.Xor(y,z3.Extract(n,n,x)==1)
        return y
    def final(ax,delta):
        if not delta:
            bx=b|0x8000
            # Same final OR, same inputs. AF undefined: do not constrain its bit.
            return [ax,bx,False,pf(bx),bx==0,sf(bx),False]
        y=ax+delta
        af=(ax&15)==(15 if delta==1 else 0)
        of=ax==(0x7fffffff if delta==1 else 0x80000000)
        # CF is cleared by both AND encodings; MOV INC/DEC preserve that CF.
        return [ax,y,False,pf(y),af,y==0,sf(y),of]
    def query(name,formula,status):
        s=z3.Solver();s.add(formula);result=s.check()
        assert result==status
        return dict(test=name,result=str(result),witness=str(s.model()) if status==z3.sat else None)
    tests=[query('dword mask versus high-byte mask',original!=folded,z3.unsat)]
    for delta in (-1,0,1):
        tests.append(query('end of block '+str(delta),z3.Or([x!=y for x,y in zip(final(original,delta),final(folded,delta))]),z3.unsat))
    # Never assume intermediate flags invariant or that the two input loads agree.
    tests.append(query('intermediate SF may differ',sf(original)!=sf(z3.Extract(15,8,folded)),z3.sat))
    tests.append(query('coalesced reads unsafe',z3.And(a==0,b==1,(b|0x8000)!=(a|0x8000)),z3.sat))
    tests.append(query('OR BH would change SF',sf(b|0x8000)!=sf(z3.Extract(15,8,b|0x8000)),z3.sat))
    return tests

REGS=[UC_X86_REG_EAX,UC_X86_REG_EBX,UC_X86_REG_ECX,UC_X86_REG_EDX,UC_X86_REG_ESI,UC_X86_REG_EDI,UC_X86_REG_ESP,UC_X86_REG_EBP,UC_X86_REG_EFLAGS]
DATA=0x400000
def machine(a,fragment,target,extra,reads):
    uc=Uc(UC_ARCH_X86,UC_MODE_32)
    base=BASE[WIN]
    uc.mem_map(base+0xc3000,4096)
    uc.mem_map(base+0x127000,8192)
    uc.mem_map(DATA,4096)
    uc.mem_write(base+a,fragment)
    for pc,body in extra.items():uc.mem_write(base+pc,body)
    pcs=[];op=[];words=[]
    def record(uc,addr,size,user):pcs.append(addr-base)
    def rw(uc,access,addr,size,value,user):
        assert access==UC_MEM_READ and size==4 and addr==DATA+(4 if reads==2 else 0)
        uc.mem_write(addr,struct.pack('<I',words[len(op)]))
        op.append([addr,size])
    uc.hook_add(UC_HOOK_CODE,record)
    uc.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,rw)
    def run(reg,first,second):
        pcs.clear();op.clear();words[:]=[first,second]
        for key,val in zip(REGS,reg):uc.reg_write(key,val)
        uc.emu_start(base+a,base+target,count=18)
        assert uc.reg_read(UC_X86_REG_EIP)==base+target and len(op)==reads
        return ([uc.reg_read(key) for key in REGS],op.copy(),pcs.copy())
    return run

def test_site(r,im):
    base=BASE[WIN];start,end=r['source_span'];w=r['window_RVA']
    target=r['selected_prefix_RVA'];t=r['trampoline_RVA'];n=r['trampoline_bytes']
    dual=w-start==11
    a=start-(6 if dual else 2)
    prefix=im.get_data(a,start-a)
    expected='8b41048b5904' if dual else '8b01'
    assert prefix.hex()==expected
    ref=bytes.fromhex(r['source_resident'])
    assert ref==im.get_data(start,end-start)
    assert ref[:5].hex()=='25ff7fffff'
    assert relative(code(ref[-5:],w)[0])==r['resident_target']
    bodies={t:im.get_data(t,n)}
    if dual:
        assert bodies[t][:6].hex()=='90e915000000'
        assert relative(code(bodies[t][1:6],t+1)[0])==target
    else:
        assert ref[-6]==0x90 and r['resident_target']==target
    direct=ref[:-5]+jump(w,target)
    # Mask witness only. Preserve exactly both LOCK slots and source JMP PCs.
    # Two filler bytes are executed; they are NOT credited as free space.
    folded=bytes.fromhex('80e47f')+direct[5:-5-(not dual)]+b'\x90\x90'+direct[-5-(not dual):]
    assert len(folded)==len(direct)
    assert relative(code(folded,start)[-1])==target
    variants=dict(original=ref,mask_and_direct_with_two_fillers=folded)
    if dual:variants['direct_only']=direct
    machines={k:machine(a,prefix+b,target,bodies,2 if dual else 1) for k,b in variants.items()}
    rng=random.Random(0x386000+r['site_RVA'])
    vec=[0,1,0xf,0x10,0x7f,0x80,0xff,0x100,0x7fff,0x8000,0x8001,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff]
    trials=[(x,y) for x in vec for y in vec]+[(rng.getrandbits(32),rng.getrandbits(32)) for _ in range(256)]
    traces={};if_counts=[0,0]
    for number,(x,y) in enumerate(trials):
        flags=2|(rng.getrandbits(32)&0xcd5)|((number&1)<<9)
        if_counts[(flags>>9)&1]+=1
        reg=[rng.getrandbits(32) for _ in range(8)]+[flags];reg[2]=DATA
        result={k:f(reg,x,y) for k,f in machines.items()}
        regs,mem,pcs=result['original']
        assert regs[0]==x&0xffff7fff
        if dual:assert regs[1]==(y|0x8000)
        else:
            delta=1 if ref[7]==0x42 else -1
            assert regs[3]==(regs[0]+delta)&0xffffffff
        for k,(out,access,path) in result.items():
            assert out==regs and mem==access
            assert traces.setdefault(k,path)==path
        if dual:assert result['direct_only'][2]==pcs[:-2] and pcs[-2:]==[t,t+1]
    return dict(site_RVA=r['site_RVA'],entries=r['helper_entries'],instructions={k:item.hex() for k,item in variants.items()},paths=traces,matched_vectors=len(trials),IF0_IF1=if_counts,reads_per_vector=2 if dual else 1,compacted_mask_bytes=2,certified_unused_bytes=0,removed_effective_JMPs_per_selected_execution=int(dual))

def main():
    inv=read(HERE/'top10.json')
    _,im,_=sources(WIN)
    tests=prove()
    sites=[test_site(r,im) for r in inv['rows'] if r['module']==WIN]
    report=dict(script_sha256=sha(Path(__file__)),input_sha256=sha(HERE/'top10.json'),z3=z3.get_version_string(),unicorn=unicorn.__version__,solver=tests,sites=sites,mask_vectors=sum(x['matched_vectors'] for x in sites),direct_only_vectors=sum(x['matched_vectors'] for x in sites if x['removed_effective_JMPs_per_selected_execution']),dynamic_mask_coverage=sum(x['entries'] for x in sites),dynamic_direct_coverage=sum(x['entries'] for x in sites if x['removed_effective_JMPs_per_selected_execution']),limits=['Conditional on normal UP path in the sealed capture. Stop immediately before PUSHFD/CLI/PUSHAD. No claims about re-executing the atomic operation, OS interrupts or cycles.','Input reads independently controlled by the test harness. No memory writes by the tested code. No assumption that two reads of an address are equal.','AND AH changes intermediate SF/ZF/PF. Final INC/DEC resets arithmetic flags except CF=0; OR overwrites them except undefined AF, which is compared empirically only. No AF universality inferred.','The two fillers keep the original JMP and LOCK positions for the semantic test. These bytes are still executed. No PE space reclaimed.'])
    output('regression.json',report)
    print(report['mask_vectors'],report['direct_only_vectors'],report['dynamic_direct_coverage'],tests)

if __name__=='__main__':main()
