"""Extend component relation to every cache byte and retain a stale-cache negative."""
from v55_common import *
import symbolic_cpu386_v55 as e
import z3,importlib
from formal_guard_v55 import prove

def main():
    component=read(OUT/'cpu-cache/component-equivalence.json');image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    old=bytes.fromhex(component['original_bytes']);new=bytes.fromhex(component['candidate_wrapper_bytes']);cache=component['hypothetical_absolute_cache_address']
    class Code:
        def get_data(self,at,n):
            if 0x2000<=at<0x2000+len(new):return new[at-0x2000:at-0x2000+n]
            if 0x3000<=at<0x3000+len(old):return old[at-0x3000:at-0x3000+n]
            return image.get_data(at,n)
    def state(engine,label,value):
        s=engine.State(label);s.flags=(s.flags&engine.bv(0xed5))|engine.bv(2)
        s.memory=engine.store(s.memory,engine.bv(cache),value,1)
        pre=z3.And(z3.UGE(s.r['esp'],engine.bv(0x80010000)),z3.ULE(s.r['esp'],engine.bv(0xffff0000)),
            (s.r['esp']&3)==0,engine.disjoint(engine.bv(cache),1,s.r['esp']-engine.bv(4),12))
        return s,pre
    value=z3.BitVec('CPU_cache_arbitrary_byte',8);s,pre=state(e,'CacheAll',value)
    original,_=e.execute(image,0xf2b90,s);candidate,_=e.execute(Code(),0x2000,s);assert len(original)==1 and len(candidate)==2
    a=original[0];proofs=[]
    for i,b in enumerate(candidate):
        violation=z3.Or(*[a.r[r]!=b.r[r]for r in e.REGS],a.memory!=b.memory,a.return_pc!=b.return_pc,
            (a.flags&e.bv(0xffffffef))!=(b.flags&e.bv(0xffffffef)))
        result=prove('CPU-cache-all256-path-'+str(i),z3.And(pre,a.condition,b.condition),violation,timeout_ms=30000)
        emit('cpu-cache/all256-path-'+str(i)+'.json',result);assert result['accepted'];proofs.append(result)
    source=(ROOT/'symbolic_cpu386_v55.py').read_text();updated=source.replace("s.flags=(s.pop()&bv(0xed5))|bv(2)","s.flags=(s.pop()&bv(0x40ed5))|bv(2)")
    assert updated!=source;put(ROOT/'symbolic_cpu486_v55.py',updated.encode());e486=importlib.import_module('symbolic_cpu486_v55')
    s,pre=state(e486,'CacheStale486',e486.bv(1,8));a,_=e486.execute(image,0xf2b90,s);b,_=e486.execute(Code(),0x2000,s)
    assert len(a)==1
    stale=prove('CPU-cache-stale-positive-486-negative',z3.And(pre,a[0].condition,z3.Or(*[r.condition for r in b])),
        z3.Or(*[z3.And(r.condition,r.r['eax']!=a[0].r['eax'])for r in b]),timeout_ms=30000)
    assert stale['status']=='COUNTEREXAMPLE';emit('cpu-cache/stale-positive-486-negative.json',stale)
    cpu=z3.Bool('physical_CPU_is_genuine386');family=z3.Bool('PCR_family3');single=z3.Bool('single_processor')
    before=z3.BitVec('cache_before',8);after=z3.If(before==0,z3.If(family&single&cpu,e.bv(1,8),e.bv(2,8)),before)
    invariant=z3.Implies(before==1,cpu);next_invariant=z3.Implies(after==1,cpu)
    induction=prove('CPU-cache-conditional-producer-invariant',invariant,z3.Not(next_invariant),timeout_ms=10000)
    assert induction['accepted'];emit('cpu-cache/conditional-producer-induction.json',induction)
    emit('cpu-cache/all-states-and-invariant.json',dict(status='COMPONENT_NORMAL_ALL256_WITH_CONDITIONAL_EPOCH_INVARIANT',
        component_record_sha256=sha(OUT/'cpu-cache/component-equivalence.json'),all_byte_paths=proofs,
        stale_positive_negative=stale,producer_induction=induction,
        genuine386_normal_domain_only=True,
        changing_hardware_or_untrusted_cache_write_not_admitted=True,
        induction_assumes_fixed_CPU_and_only_verified_producer_writes=True,
        binary_all_writer_alias_closure_not_inferred_from_abstract_induction=True,
        actual_hardware_debug_negative_still_blocks_unconditional_replacement=True,
        candidate_admitted=False,system_integrated=False))
    print('CPU cache: all256 byte values proved in genuine386 normal domain; stale positive on486 rejected; conditional producer invariant proved',flush=True)

if __name__=='__main__':main()
