"""Permanent checks: a completed experiment is not an API certificate."""
from v44_common import *
import analyze_components_v44 as analysis,z3 as z

def main():
    checks=[]
    for name in ['calibration-results-r2.json','reader-qualification-r2.json','target-reader-qualification-r2.json','mode-calibration-results-r2.json']:
        assert read(OUT/name)['passed'];checks.append(dict(name=name,passed=True))
    data=read(OUT/'component-analysis.json');assert len(data['rows'])==6
    for r in data['rows']:
        again=analysis.one(OUT/'windows'/r['folder']);assert again==r
        assert not r['live_CSRSS_patched']and not r['prototype_installed_as_export']
        assert len(r['CSR_old_exception_negatives'])==(9 if r['actual_CPU']['family']=='am386dx'else 0)
        if r['actual_CPU']['family']=='am386dx':assert all(m['all_four_groups_faster']for m in r['measurements'])
        else:assert all(m['cycles_saved']<0 for m in r['measurements'])
    checks.append(dict(name='six independent component boots; known old 386 faults remain failures',passed=True))
    assert analysis.decrement_flags(42)&16==0 and analysis.flags(42,0xffffffff)&16==16
    checks.append(dict(name='DEC after XADD preserves XADD CF but produces subtraction AF',passed=True))
    proofs=read(OUT/'component-proofs-r2.json');artifacts=[]
    def walk(value):
        if isinstance(value,dict):
            if 'path'in value and 'result'in value and 'sha256'in value:
                p=Path(value['path']);assert sha(p)==value['sha256'];s=z.Solver();s.set(timeout=10000);s.from_string(p.read_text());answer=str(s.check());assert answer==value['result'];artifacts.append(dict(path=str(p),result=answer))
            for x in value.values():walk(x)
        elif isinstance(value,list):
            for x in value:walk(x)
    walk(proofs)
    assert len(read(OUT/'affine-PIT-results.json')['rows'])==25
    for name in ['RF-model-regression.json','debug-control-regression.json']:
        assert not read(OUT/name)['all_architectural_cases_passed']
    rf=read(OUT/'RF-retirement-results.json');assert len(rf['rows'])==5 and all(x['RF']==[True,False]and not x['architectural_pass']for x in rf['rows'])
    session=read(OUT/'normal-session-analysis.json');assert session['normal_logon_probe_passed']and not session['prolonged_stability_certified']
    for path,digest in read(OUT/'synthesis-catalog.json')['models'].items():assert sha(path)==digest
    emit('regression-results-r2.json',dict(passed=True,checks=checks,SMT_replays=artifacts,architectural_debug_ROM_passed=False,debug_control_failure_not_assigned_to_RF_alone=True,RF_retirement_independently_failed=True,proof_model_r1_valid_for_full_DEC_flags=False,bounded_normal_logon_test_passed=True,full_system_certified=False,new_global_optimizations_installed=0))
    print('v44 regressions passed; architectural debug probes remain FAIL, not waived',flush=True)

if __name__=='__main__':main()
