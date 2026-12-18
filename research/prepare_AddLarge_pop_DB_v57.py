"""New candidate-only data breakpoint bank; accepted original cases reused."""
from v57_common import *
import ast,subprocess


def main():
    parent=ROOT/'AddLarge_DB_ROM_v57.py';source=parent.read_text()
    source=source.replace('AddLarge-DB','AddLarge-pop-DB')
    old="parent=read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json')\n    bodies=[bytes.fromhex(parent[k])for k in ['original_bytes','candidate_bytes']]"
    new="bodies=[(OUT/'AddLarge-pop'/n).read_bytes()for n in ['original.bin','candidate.bin']]"
    assert source.count(old)==1;source=source.replace(old,new)
    assert source.count('for version in range(2):')==1
    source=source.replace('for version in range(2):','for version in [1]:')
    assert source.count('edit_candidate_expected=dict(A=1,B=77)')==1
    source=source.replace('edit_candidate_expected=dict(A=1,B=77)','edit_candidate_expected=dict(A=0,B=1)')
    source=source.replace('ROM predeclared:4cases','ROM predeclared:2candidate-only cases')
    ast.parse(source)
    dest=ROOT/'AddLarge_pop_DB_ROM_v57.py';put(dest,source.encode('utf-8'))
    result=subprocess.run([sys.executable,'-B',str(dest),'build'],cwd=ROOT,capture_output=True)
    put(OUT/'AddLarge-pop-DB/build.txt',result.stdout+result.stderr)
    assert result.returncode==0,result.stderr.decode(errors='replace')
    plan=read(OUT/'AddLarge-pop-DB/predeclared.json');assert len(plan['cases'])==2
    assert all(r['version']==1 for r in plan['cases'])
    assert plan['body_hashes'][1]==sha(OUT/'AddLarge-pop/candidate.bin')
    baseline=OUT/'AddLarge-DB/r1-analysis.json';prior=read(baseline)
    assert prior['all_predeclared_checks_pass']
    emit('AddLarge-pop-DB/execution-binding.json',dict(time_UTC=utcnow(),
        parent_builder_sha256=sha(parent),new_builder_sha256=sha(dest),plan_sha256=sha(OUT/'AddLarge-pop-DB/predeclared.json'),
        reference_analysis_sha256=sha(baseline),candidate_body_sha256=plan['body_hashes'][1],
        new_hypothesis='Retaining the second argument read in POP variant should preserve original argument-edit recovery instead of inheriting the eliminated-reload negative',
        only_candidate_control_and_edit_execute=True,accepted_original_cases_not_replayed=True,
        original_body_present_but_not_called=True,
        no_new_observer_or_NT4_handler_claim=True,not_executed=True))
    print('Prepared two candidate-only POP datawatch cases; original accepted controls/edit reused by hash; no guest execution',flush=True)


if __name__=='__main__':main()
