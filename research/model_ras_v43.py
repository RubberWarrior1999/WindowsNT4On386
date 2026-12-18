"""Arbitrary initial BV32 state; bounded schedules and explicit commit contracts."""
from v43_common import *
import z3 as z,itertools,collections

def main():
    initial=z.BitVec('initial',32);s=z.Solver();s.set(timeout=30000);bad=[];checked=0;commits=0
    def operation(t,m):return m+1 if t==0 else m^z.BitVecVal(0x80000001,32) if t==1 else z.If(m==0,z.BitVecVal(7,32),m)
    schedules=sorted(set(itertools.permutations((0,0,0,1,1,1,2,2,2))))
    for order in schedules:
        mem=initial;pc=[0,0,0];loaded=[None]*3;tmp=[None]*3;prior=None
        def step(t):
            nonlocal mem,commits
            if pc[t]==0:loaded[t]=mem
            elif pc[t]==1:tmp[t]=operation(t,loaded[t])
            else:
                bad.append(loaded[t]!=mem);bad.append(tmp[t]!=operation(t,mem));mem=tmp[t];commits+=1
            pc[t]+=1
        for t in order:
            if prior is not None and prior!=t and 0<pc[prior]<3:pc[prior]=0
            if pc[t]<3:step(t)
            prior=t
        for t in range(3):
            if pc[t]>=3:continue
            if prior is not None and prior!=t and 0<pc[prior]<3:pc[prior]=0
            while pc[t]<3:step(t)
            prior=t
        assert pc==[3,3,3];checked+=1
    s.add(z.Or(*bad));answer=s.check();assert answer==z.unsat;put(OUT/'smt/ras-three-threads.smt2',s.to_smt2().encode())
    fault_rows=[]
    # COW/page-in may permit an interfering writer. Correct recovery reloads;
    # merely retrying the saved store is demonstrably wrong.
    m,w=z.BitVecs('fault_loaded external_write',32)
    for event in ['page_in','COW_mapping_replacement','user_exception_continue','kernel_external_writer']:
        stale=m+1;correct=w+1;f=z.Solver();f.add(stale!=correct);a=f.check();assert a==z.sat
        put(OUT/('smt/'+event+'-stale-store.smt2'),f.to_smt2().encode())
        fault_rows.append(dict(event=event,result=str(a),counterexample=str(f.model()),correct_policy='abort attempt, resolve normally, reload current mapping and value before commit',real_NT_recovery_proved=False))
    lo,hi,nlo,nhi=z.BitVecs('low high newlow newhigh',32);observer=z.Concat(hi,nlo);old=z.Concat(hi,lo);new=z.Concat(nhi,nlo)
    f=z.Solver();f.add(lo!=nlo,hi!=nhi,observer!=old,observer!=new);assert f.check()==z.sat
    put(OUT/'smt/torn64.smt2',f.to_smt2().encode());torn=str(f.model())
    versions=[]
    for delta in [0xffff,0x10001]:
        q=z.Solver();q.add(hi+delta==hi);assert q.check()==z.unsat
        put(OUT/('smt/SList-high-fixed-'+str(delta)+'.smt2'),q.to_smt2().encode())
        versions.append(dict(delta=delta,fixed_high_invariant='IMPOSSIBLE_FOR_SUCCESSFUL_UPDATE',result='unsat'))
    emit('RAS-concurrency-model.json',dict(schedules=checked,threads=3,operations=['fetch_add(1)','xor(0x80000001)','compare_exchange(expected=0,desired=7)'],
      initial_states='all BV32 values',commit_obligations=commits,query=str(answer),arbitrary_initial_state=True,
      publication='one final DWORD store; mismatch CAS also stores observed value',linearization='final store',
      recovery_assumptions=['scheduler aborts every interrupted pre-commit attempt','inputs remain stable','register temporaries redefined','aligned ordinary RAM','no unhandled external writer','commit-end excluded','no side effects before publication'],
      exceptions=fault_rows,permissions='write denied => original write exception; no commit; model only',guard='do not suppress delivery/handler side effects',
      torn64_counterexample=torn,SList_high_word=versions,kernel_implementation=False,kernel_schedule_or_memory_model_certification=False))
    print('RAS',checked,'three-thread schedules;',commits,'arbitrary-state commit obligations UNSAT',flush=True)

if __name__=='__main__':main()
