"""New method: byte-decoded finite disjoint regions plus a separate address-injectivity theorem.

The earlier array-theory UNKNOWNs remain immutable. This does not prove CPU,
fault, debug or MP contracts, and does not modify kernel bytes.
"""
from v55_common import *
import symbolic_native_v55 as engine
import z3
from prove_native_contracts_v55 import common,pointer,away,query

class Regions:
    def __init__(self,regions,cells=None,writes=None):
        self.regions=regions;self.cells=cells or {(name,i):z3.BitVec('region_'+name+'_'+str(i),8)
            for name,base,lo,hi in regions for i in range(lo,hi)}
        self.writes=writes or []
    def locate(self,address):
        for name,base,lo,hi in self.regions:
            delta=z3.simplify(address-base)
            if not z3.is_bv_value(delta):continue
            offset=delta.as_long();offset=offset if offset<2**31 else offset-2**32
            if lo<=offset<hi:return name,offset
        raise AssertionError(('Unclassified actual memory access',str(address)))

def region_load(memory,address,n):
    assert isinstance(memory,Regions)
    return z3.Concat(*[memory.cells[memory.locate(address+engine.bv(i))]for i in reversed(range(n))])if n>1 else memory.cells[memory.locate(address)]

def region_store(memory,address,value,n):
    assert isinstance(memory,Regions);value=engine.fit(value,n*8);cells=dict(memory.cells);writes=list(memory.writes)
    for i in range(n):
        key=memory.locate(address+engine.bv(i));cells[key]=z3.Extract(i*8+7,i*8,value);writes.append(key)
    return Regions(memory.regions,cells,writes)

def main():
    s=engine.State('Compare64Regions');sp=s.r['esp'];target=s.r['ecx'];desired_ptr=s.r['edx']
    comparand_ptr=z3.BitVec('Compare64Regions_comparand_ptr',32)
    regions=[('stack',sp,-12,12),('target',target,0,8),('desired',desired_ptr,0,8),('comparand',comparand_ptr,0,8)]
    s.memory=Regions(regions)
    old=z3.BitVec('Compare64Regions_old',64);desired=z3.BitVec('Compare64Regions_desired',64);comparand=z3.BitVec('Compare64Regions_comparand',64)
    for address,value,n in[(target,old,8),(desired_ptr,desired,8),(comparand_ptr,comparand,8),(sp+engine.bv(4),comparand_ptr,4)]:
        s.memory=region_store(s.memory,address,value,n)
    pointers=[target,desired_ptr,comparand_ptr]
    pre=z3.And(common(s),*[pointer(a,8)for a in pointers],*[away(s,a,8)for a in pointers],
        *[engine.disjoint(pointers[i],8,pointers[j],8)for i in range(3)for j in range(i)])
    points=[base+engine.bv(i)for name,base,lo,hi in regions for i in range(lo,hi)]
    binding=query('Compare64-r3-region-address-injectivity',pre,z3.Not(z3.Distinct(*points)))
    emit('native-contracts/Compare64-r3-region-address-injectivity.json',binding)
    assert binding['accepted']
    original_load,original_store=engine.load,engine.store
    try:
        engine.load,engine.store=region_load,region_store
        image=pe((REF/'sources/ntoskrnl.exe').read_bytes());paths,decoded=engine.execute(image,0x3e3ec,s)
    finally:engine.load,engine.store=original_load,original_store
    assert len(paths)==3
    expected=dict(s.r);expected.update(eax=z3.Extract(31,0,old),edx=z3.Extract(63,32,old),
        ecx=z3.Extract(63,32,desired),esp=sp+engine.bv(12))
    spec=region_store(s.memory,target,z3.If(old==comparand,desired,old),8)
    for address,value in[(sp-engine.bv(4),s.r['ebx']),(sp-engine.bv(8),s.r['ebp']),(sp-engine.bv(12),s.flags)]:
        spec=region_store(spec,address,value,4)
    proofs=[]
    for i,out in enumerate(paths):
        violations=[out.r[r]!=expected[r]for r in engine.REGS]
        violations += [out.flags!=s.flags,out.return_pc!=region_load(s.memory,sp,4)]
        violations += [out.memory.cells[key]!=spec.cells[key]for key in s.memory.cells]
        result=query('Compare64-r3-regions-normal-path-'+str(i),z3.And(pre,out.condition),z3.Or(*violations))
        emit('native-contracts/Compare64-r3-regions-normal-path-'+str(i)+'.json',result);proofs.append(result)
        assert result['accepted'],(i,result['status'])
    # An independently stated incorrect unconditional write must remain rejected.
    success=next(out for out in paths if any(e['kind']=='write'and z3.eq(z3.simplify(e['address']),target)for e in out.events))
    negative=query('Compare64-r3-incorrect-no-write-control',z3.And(pre,success.condition,desired!=old),
        region_load(success.memory,target,8)!=old)
    emit('native-contracts/Compare64-r3-incorrect-no-write-control.json',negative);assert negative['status']=='COUNTEREXAMPLE'
    record=dict(status='PROVED_NORMAL_WITH_REGION_EXTENSION',entry=0x3e3ec,source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        original_decoder_sha256=sha(ROOT/'symbolic_native_v55.py'),region_adapter_sha256=sha(ROOT/'prove_compare64_regions_v55.py'),
        instructions=[dict(RVA=a,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str)for a,op in sorted(decoded.items())],
        region_byte_count=len(points),address_injectivity=binding,paths=proofs,negative_control=negative,
        memory_extension_argument='Every actual access resolves to a declared region byte. Injectivity proves distinct physical linear byte addresses in the original precondition. Both machines leave all undeclared bytes unchanged; equal declared cells extend to equality for every entry byte array.',
        domain=str(pre),prior_array_UNKNOWN_results_preserved=True,
        all_normal_GPR_defined_flags_returns_and_memory=True,
        fault_interrupt_debug_memory_lifetime_and_MP_contracts_not_closed=True,
        replacement_admitted=False,system_integrated=False)
    emit('native-contracts/ExInterlockedCompareExchange64-UP-normal-r3-regions.json',record)
    print('Compare64 normal relation proved: address injectivity, all three paths, 48 byte cells; earlier UNKNOWNs preserved',flush=True)

if __name__=='__main__':main()
