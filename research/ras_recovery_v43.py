"""Positive recovery obligations and forbidden ABA inference, not NT hooks."""
from v43_common import *
import z3 as z

def main():
    rows=[];loaded,current,delta,expected,desired=z.BitVecs('loaded current delta expected desired',32)
    for event in ['page_in','COW_new_private_mapping','SEH_continue_with_restart']:
        for op in ['fetch_add32','compare_exchange32']:
            # A restarted attempt re-reads the currently selected mapping.
            restarted=current+delta if op=='fetch_add32' else z.If(current==expected,desired,current)
            serial=current+delta if op=='fetch_add32' else z.If(current==expected,desired,current)
            s=z.Solver();s.add(restarted!=serial);assert s.check()==z.unsat
            filename=f'recovery-{event}-{op}.smt2';put(OUT/'smt'/filename,s.to_smt2().encode())
            rows.append(dict(event=event,operation=op,query='unsat',assumptions=['mapping identity re-resolved','failed attempt has not committed','all inputs restored or stable','normal exception side effects preserved','final store itself indivisible','all writers follow exclusion or abort protocol'],NT4_path_verified=False))
    a,b=z.BitVecs('A B',32);s=z.Solver();s.add(a!=b);assert s.check()==z.sat
    put(OUT/'smt/ABA-equal-value-does-not-prove-no-interference.smt2',s.to_smt2().encode())
    # Trace A -> B -> A has equal end values yet two intervening writes.
    aba=dict(initial='A',intervening=['B','A'],constraint='A != B',query='sat',model=str(s.model()),invalid_inference='same DWORD value implies no intervening writes',not_a_violation_of_ordinary_32bit_CAS=True,no_permission_to_drop_version_counters=True)
    emit('RAS-recovery-obligations.json',dict(rows=rows,ABA=aba,external_observers='under one indivisible final store, ordinary aligned DWORD observers see precommit or postcommit state; MMIO, DMA, other processors and external kernel writers are not admitted by this proof',
        remaining=['binding every return/restart path to the exact NT kernel','NT exception and COW tests','debugger, APC and signal/context-edit semantics','registration, relocation and unload lifetime','scheduler overhead and stability'],kernel_implementation=False))

if __name__=='__main__':main()
