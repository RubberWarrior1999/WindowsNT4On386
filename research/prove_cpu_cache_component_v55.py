"""Component-only positive-cache study; no kernel patch or claimed performance gain."""
from v55_common import *
import importlib
import z3
from kernel_386_v14 import assemble
from formal_guard_v55 import prove

def main():
    original=(ROOT/'symbolic_native_v55.py').read_text()
    # Explicit local 386 model: ID/AC cannot be changed by POPFD in this domain.
    text=original.replace('s=pending.pop();assert s.steps<max_steps',
        's=pending.pop()\n        if z3.is_false(z3.simplify(s.condition)):continue\n        assert s.steps<max_steps')
    text=text.replace("elif mnemonic=='popfd':s.flags=s.pop()","elif mnemonic=='popfd':s.flags=(s.pop()&bv(0xed5))|bv(2)")
    text=text.replace("elif mnemonic in ['and','or','xor']:","elif mnemonic in ['and','or','xor','test']:")
    text=text.replace("'xor':lambda:a^b}","'xor':lambda:a^b,'test':lambda:a&b}")
    text=text.replace('s.write(args[0],value,md)\n        elif mnemonic in [\'shr\'',
        "if mnemonic!='test':s.write(args[0],value,md)\n        elif mnemonic in ['shr'")
    assert text!=original and "'test':lambda:a&b"in text
    path=ROOT/'symbolic_cpu386_v55.py';put(path,text.encode());e=importlib.import_module('symbolic_cpu386_v55')
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());old=image.get_data(0xf2b90,110)
    assert old[-1]==0xc3
    cache=0x801f9c90
    candidate=assemble(f'pushfd; cmp byte ptr [{cache}],1; jne cold; pop esi; xor ecx,ecx; mov eax,1; ret; cold: popfd; jmp 0x3000;',0x2000)
    class Code:
        def get_data(self,at,n):
            if 0x2000<=at<0x2000+len(candidate):return candidate[at-0x2000:at-0x2000+n]
            if 0x3000<=at<0x3000+len(old):return old[at-0x3000:at-0x3000+n]
            return image.get_data(at,n)
    proofs=[];pathsizes=[]
    for state in [0,1,2,3,255]:
        s=e.State('CPUCache_'+str(state));entry=z3.BitVec('CPUCache_entry_flags_'+str(state),32)
        s.flags=(entry&e.bv(0xed5))|e.bv(2);s.memory=e.store(s.memory,e.bv(cache),e.bv(state,8),1)
        pre=z3.And(z3.UGE(s.r['esp'],e.bv(0x80010000)),z3.ULE(s.r['esp'],e.bv(0xffff0000)),
            (s.r['esp']&3)==0,e.disjoint(e.bv(cache),1,s.r['esp']-e.bv(4),12))
        original_paths,_=e.execute(image,0xf2b90,s);candidate_paths,_=e.execute(Code(),0x2000,s)
        # A symbolic stack store may appear to alias cache before applying pre.
        # Persist satisfiability for every fork; do not silently discard paths.
        feasible=[]
        for i,pathout in enumerate(candidate_paths):
            solver=z3.Solver();solver.set(timeout=10000);solver.add(pre,pathout.condition)
            smt=OUT/'SMT'/('CPU-cache-component-state-'+str(state))/('fork-'+str(i)+'.smt2')
            put(smt,solver.to_smt2().encode());answer=str(solver.check())
            emit('cpu-cache/state-'+str(state)+'-fork-'+str(i)+'.json',dict(status=answer,
                query_sha256=sha(smt),query_path=str(smt),unknown_reason=solver.reason_unknown()if answer=='unknown'else None))
            assert answer in['sat','unsat']
            if answer=='sat':feasible.append(pathout)
        candidate_paths=feasible
        assert len(original_paths)==len(candidate_paths)==1
        a=original_paths[0];b=candidate_paths[0]
        violation=z3.Or(*[a.r[r]!=b.r[r]for r in e.REGS],a.memory!=b.memory,a.return_pc!=b.return_pc,
            (a.flags&e.bv(0xffffffef))!=(b.flags&e.bv(0xffffffef)))
        proof=prove('CPU-cache-component-state-'+str(state),z3.And(pre,a.condition,b.condition),violation,timeout_ms=30000)
        emit('cpu-cache/component-state-'+str(state)+'.json',proof);assert proof['accepted'],(state,proof['status'])
        proofs.append(dict(cache_state=state,proof=proof))
        pathsizes.append(dict(cache_state=state,original_executed_instructions=a.steps,candidate_executed_instructions=b.steps,
            original_memory_events=len(a.events),candidate_memory_events=len(b.events)))
    emit('cpu-cache/component-equivalence.json',dict(status='PROVED_COMPONENT_ENDPOINT_ONLY',source_sha256=sha(REF/'sources/ntoskrnl.exe'),
        original_RVA=0xf2b90,original_bytes=old.hex(),candidate_wrapper_bytes=candidate.hex(),
        original_code_bytes=len(old),wrapper_plus_original_copy_bytes=len(candidate)+len(old),
        hypothetical_absolute_cache_address=cache,proofs=proofs,instruction_and_memory_event_counts=pathsizes,
        model='Normal genuine-386 ID/AC immutability, 32-bit flat kernel, ordinary resident live disjoint memory, no TF/RF/VM/IOPL/NT; AF undefined after logic',
        old_stack_residual_preserved_not_just_ESP=True,
        new_cache_read_residency_fault_debug_alias_and_producer_invariant_not_yet_closed=True,
        zero_unknown_or_negative_cache_states_bypass_original_probe=True,
        actual_386_and_PIT_measurement_pending=True,
        instruction_count_is_not_cycle_measurement=True,
        absolute_relocation_interior_references_and_image_integration_pending=True,
        system_candidate_admitted=False,system_candidate_integrated=False))
    print('CPU-cache component: five cache states endpoint-equivalent; positive1 bypass only;',len(candidate),'additional code bytes with original copy; no admission',flush=True)
    print(pathsizes,flush=True)

if __name__=='__main__':main()
