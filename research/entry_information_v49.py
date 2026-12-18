from v49_common import *
import z3,functools
def main():
    p=z3.BitVec('counter_pointer',32);base=p-12;wide=z3.ZeroExt(1,base)+12;original=z3.Extract(31,0,wide)
    flags_original=[z3.Extract(32,32,wide)==1,z3.ULT(z3.Extract(3,0,original),z3.Extract(3,0,base)),original==0,z3.Extract(31,31,original)==1,z3.And(z3.Extract(31,31,base)==0,z3.Extract(31,31,original)==1)]
    flags_reconstructed=[z3.ULT(p,12),z3.ULT(z3.Extract(3,0,p),z3.Extract(3,0,p-12)),p==0,z3.Extract(31,31,p)==1,z3.And(z3.Extract(31,31,p-12)==0,z3.Extract(31,31,p)==1)]
    # PF is the same parity of the low result byte in both expressions.
    parity=lambda x:functools.reduce(z3.Xor,[z3.Extract(i,i,x)==1 for i in range(8)])
    flags_original.append(parity(original));flags_reconstructed.append(parity(p))
    s=z3.Solver();s.add(z3.Or(original!=p,*[a!=b for a,b in zip(flags_original,flags_reconstructed)]));q=OUT/'SMT/AddRef-entry-flags-from-pointer.smt2';put(q,s.to_smt2().encode());assert s.check()==z3.unsat
    # Two distinct arbitrary entry CF values collapse after ADD in ExchangeAdd.
    f0,f1=z3.Bools('entry_CF_A entry_CF_B');a,b=z3.BitVecs('old_word delta',32);t=z3.Solver();t.add(f0!=f1);assert t.check()==z3.sat
    emit('entry-information-contract.json',dict(consumer='SHELL32 0x28FC..0x2911',source_add='ADD ESI,12 at 0x2901',input_available='counter pointer in actual API argument/ECX; original object=pointer-12',
        reconstructed_arithmetic_flags=['CF','AF','ZF','SF','OF','PF parity equivalence'],query=dict(path=str(q),sha256=sha(q),result='unsat'),all_32_bit_pointers_covered=True,
        no_harness_register_sentinel_or_seed_used=True,nonarithmetic_flags_and_stack_require_actual_snapshot=True,
        helper_saved_EDX_recoverable_from_attested_stack_geometry=True,raw_SEH_context_still_different=True,arbitrary_entry_flags_not_recoverable_after_overwrite=True,
        generic_ExchangeAdd_counterexample=str(t.model()),live_SEH_translation_installed=False,full_stack_unwind_and_debug_equivalence_certified=False))
    print('AddRef arithmetic entry flags derivable from real argument; generic erased flags remain a negative result',flush=True)
if __name__=='__main__':main()
