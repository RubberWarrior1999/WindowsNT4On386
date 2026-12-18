from v51_common import *
source=ROOT/'prove_GDI_independent_v51.py';text=source.read_text()
anchor="domain_status=str(domain.check());assert domain_status=='sat'"
replacement="put(OUT/'SMT/GDI-independent-v51-r2/domain.smt2',domain.to_smt2().encode());domain_status=str(domain.check());assert domain_status=='sat'"
assert text.count(anchor)==1;text=text.replace(anchor,replacement)
anchor="status=str(solver.check());assert status=='unsat'"
replacement="put(OUT/'SMT/GDI-independent-v51-r2/equivalence.smt2',solver.to_smt2().encode());status=str(solver.check());assert status=='unsat'"
assert text.count(anchor)==1;text=text.replace(anchor,replacement)
anchor="negative_status=str(negative.check());assert negative_status=='sat'"
replacement="put(OUT/'SMT/GDI-independent-v51-r2/altered-scale.smt2',negative.to_smt2().encode());negative_status=str(negative.check());assert negative_status=='sat'"
assert text.count(anchor)==1;text=text.replace(anchor,replacement)
anchor="witness={k:negative.model().eval(v,model_completion=True).as_long()for k,v in initial.items()}"
replacement=anchor+"\n    flag_mutant=bytearray(NEW);assert flag_mutant[-1]==0xf0;flag_mutant[-1]=0xc6\n    fm,ff,fd=execute(bytes(flag_mutant),initial,initial_flags,'flag_mutant')\n    flag_control=z3.Solver();flag_control.add(z3.Or(*[of[k]!=ff[k]for k in FLAGS]))\n    put(OUT/'SMT/GDI-independent-v51-r2/reversed-compare.smt2',flag_control.to_smt2().encode())\n    flag_status=str(flag_control.check());assert flag_status=='sat'\n    assert all(z3.is_true(z3.simplify(old[k]==fm[k]))for k in REGS)"
assert text.count(anchor)==1;text=text.replace(anchor,replacement)
text=text.replace("negative_witness=witness,","negative_witness=witness,flag_only_negative_control=flag_status,flag_only_control_preserves_GPR=True,")
text=text.replace("emit('GDI-independent-register-proof.json'","emit('GDI-independent-register-proof-r2.json'")
text=text.replace('all_three_checks=True','all_four_checks=True')
text=text.replace('all three checks','all four checks')
put(ROOT/'prove_GDI_independent_v51_r2.py',text.encode())
print('Independent GDI r2 proof retains all formulas and a flags-only negative control',flush=True)
