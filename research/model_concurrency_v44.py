"""Conditional CAS-loop model, plus counterexamples to unconditional writes."""
from v44_common import *
import functools,z3 as z

def main():
    deltas=(1,-1,7,3);commits=set();edges=0
    @functools.lru_cache(None)
    def walk(memory,stages,expected,history):
        nonlocal edges
        if all(x==2 for x in stages):
            assert memory==sum(deltas)&0xffffffff;commits.add(history);return
        for t in range(4):
            if stages[t]==2:continue
            a=list(stages);b=list(expected);m=memory;h=history;edges+=1
            if a[t]==0:b[t]=memory;a[t]=1
            elif b[t]==memory:
                m=(memory+deltas[t])&0xffffffff;a[t]=2;h=history+(t,)
            else:b[t]=memory # compare-exchange returns the current value
            walk(m,tuple(a),tuple(b),h)
    walk(0,(0,)*4,(0,)*4,())
    x=z.BitVec('initial',32);s=z.Solver();s.add((((x+1)-1)+7)+3!=x+10);assert s.check()==z.unsat;put(OUT/'smt-components-r2/four-thread-modular-final.smt2',s.to_smt2().encode())
    a,b=z.BitVecs('before concurrent_new',32);bad=z.Solver();bad.add(a!=b);assert bad.check()==z.sat
    put(OUT/'smt-components-r2/stale-RAS-store-without-restart.smt2',bad.to_smt2().encode())
    emit('concurrency-model.json',dict(threads=4,operations=['increment','decrement','fetch-add 7','fetch-add 3'],visited_states=walk.cache_info().currsize,edges=edges,linearization_orders=len(commits),final_for_all_initial_BV32='initial+10 modulo 2^32',existing_CAS_bridge_assumed_atomic=True,normal_RW_memory_only=True,failed_CAS_physical_write_observers_not_modeled=True,NT4_implementation_certified=False,RAS_without_restart_counterexample=str(bad.model()),RAS_kernel_hooks_installed=False,remaining=['real fault/COW context equivalence','stack-access failures','progress and starvation under sustained interference','debugger functionality','external memory observers','mapping and page lifetime']))

if __name__=='__main__':main()
