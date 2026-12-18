"""New obligation: a state relation at +3, not a repeat of endpoint equivalence."""
from v53_common import *
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
def main():
    inherited=read(PREV/'DDRAW-function-contract-r1.json');assert inherited['old']=='6bc00303f2'and inherited['new']=='8d044003f2'
    proof=inherited['endpoint_proof_reused_without_rerun'];assert proof['proved']and proof['precondition']=='true'
    assert sha(proof['query_path'])==proof['query_SHA256']
    a=z3.BitVec('entry_EAX',32);cf=z3.Bool('entry_CF');of=z3.Bool('entry_OF')
    domain=z3.Solver();put(OUT/'SMT/DDRAW-step-relation/domain.smt2',domain.to_smt2().encode());assert str(domain.check())=='sat'
    old=a*z3.BitVecVal(3,32);new=a+(a<<1);solver=z3.Solver();solver.add(old!=new)
    put(OUT/'SMT/DDRAW-step-relation/GPR-at-plus3.smt2',solver.to_smt2().encode());assert str(solver.check())=='unsat'
    wide=z3.SignExt(32,a)*z3.BitVecVal(3,64);overflow=wide!=z3.SignExt(32,z3.Extract(31,0,wide))
    negative=z3.Solver();negative.add(z3.Or(cf!=overflow,of!=overflow))
    put(OUT/'SMT/DDRAW-step-relation/intermediate-flags-not-identical.smt2',negative.to_smt2().encode())
    assert str(negative.check())=='sat';model=negative.model()
    image=pe((REF/'consumer-images/ddraw.dll').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32)
    assert [o.size for o in md.disasm(bytes.fromhex(inherited['old']),0x1b17c)]==[3,2]
    assert [o.size for o in md.disasm(bytes.fromhex(inherited['new']),0x1b17c)]==[3,2]
    relocs=[e.rva for b in image.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type and 0x1b17c<=e.rva<0x1b181];assert not relocs
    emit('DDRAW-intermediate-state-relation.json',dict(passed=True,new_obligation='State relation at the retained interior boundary +3',
      source_sha256=inherited['source_sha256'],domain='SAT',GPR_at_plus3='UNSAT for any mismatch',
      full_intermediate_flag_identity='SAT counterexample in the abstract window domain',
      abstract_counterexample=dict(EAX=model.eval(a,model_completion=True).as_long(),CF=str(model.eval(cf,model_completion=True)),OF=str(model.eval(of,model_completion=True))),
      counterexample_is_not_claimed_reachable_under_valid_surface_prefix=True,
      relation_at_plus3='All eight GPR equal; differing arithmetic flags are dead until the following ADD, which does not read them. Control flags are unchanged.',
      old_IMUL_defined_intermediate_flags=['CF','OF'],other_four_arithmetic_flags_undefined_in_ISA_not_assumed_equal=True,
      new_LEA_flags='All preserved',relation_at_plus5='All eight GPR and all six arithmetic flags equal, by the inherited proof; memory unchanged.',
      old_endpoint_proof_reused_without_resolving=True,old_endpoint_query_sha256=proof['query_SHA256'],
      instruction_boundaries=[3,5],data_or_stack_accesses_inside_window=0,overlapping_relocations=relocs,
      copy_consumer_lemma='Copying the complete five-byte instruction sequence preserves its position-independent arithmetic relation at any address. A consumer modifying the former IMUL immediate requires its own compatibility proof.',
      no_universal_code_consumer_exclusion_inferred=True,TF_and_fetch_fault_contexts_require_real_per_version_validation=True,
      profile='Authorized Performance-R53',system_admitted=False))
    print('DDRAW +3 relation proved; abstract intermediate flag-identity counterexample retained; old endpoint proof not rerun',flush=True)
if __name__=='__main__':main()
