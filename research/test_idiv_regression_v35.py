"""Permanent negative controls: a host exit/timeout is never a guest #DE."""
import copy,runpy,ast
import idiv_de_regression_v35 as r

def main():
    manifest=r.json.loads((r.BENCH/'manifest-DE.json').read_text());digest=r.core.sha((r.ROOT/'superopt-v34/profiler/86Box.exe').read_bytes());valid=[]
    for cpu in r.PROFILES:
        d=r.json.loads((r.OUT/'IDIV-DE-runtime/reports'/('SUPEROPT35-IDIV-DE-private-'+cpu['name'])/'result.json').read_text())
        assert r.validate_observation(d,manifest,cpu['name'],digest);valid.append(d)
    negatives=[r.json.loads((r.OUT/'division-engine-probe.json').read_text()),dict(exit_code=0,passed=True),dict(timeout=True),{}]
    for field,value in [('marker','0x35de0001'),('DE_count',2),('normal',[0,0]),('exe_sha256','wrong')]:
        d=copy.deepcopy(valid[0]);d[field]=value;negatives.append(d)
    for field in [0,1,3,4,5,6,7]:
        d=copy.deepcopy(valid[0]);d['frames'][2][field]^=1;negatives.append(d)
    assert all(not r.validate_observation(d,manifest,r.PROFILES[0]['name'],digest) for d in negatives)
    tree=ast.parse((r.ROOT/'division_relations_v35.py').read_text())
    probes=[node.value for node in ast.walk(tree) if isinstance(node,ast.Assign) and any(isinstance(t,ast.Name) and t.id=='probe_result' for t in node.targets)]
    assert len(probes)==1
    kwargs={k.arg:k.value for k in probes[0].keywords}
    assert ast.literal_eval(kwargs['passed']) is False and ast.literal_eval(kwargs['architectural_pass']) is False
    formal=r.json.loads(r.evidence('IDIV-DE-formal').read_text())
    for artifact in formal['SMT']:
        raw=r.Path(artifact['path']).read_bytes();assert r.core.sha(raw)==artifact['sha256'];s=r.z.Solver();s.from_string(raw.decode());assert s.check()==r.z.unsat
    try:r.build()
    except AssertionError as e:assert 'fresh NT4_DE_RUN_TAG' in str(e)
    else:raise AssertionError('Existing ROM evidence was not protected')
    r.os.environ['NT4_DE_RUN_TAG']='path-regression'
    tagged=runpy.run_path(str(r.ROOT/'idiv_de_regression_v35.py'),run_name='path_contract_test')
    assert tagged['BENCH']!=r.BENCH and tagged['evidence']('IDIV-DE-formal')!=r.evidence('IDIV-DE-formal')
    del r.os.environ['NT4_DE_RUN_TAG']
    r.atomic_json(r.OUT/'IDIV-DE-verdict-tests.json',dict(passed=True,positive_recorded_ROM_profiles=len(valid),negative_verdict_controls=len(negatives),immutable_formal_artifacts_replayed=2,host_exit_not_pass=True,probe_code_cannot_approve_by_returncode=True,fresh_run_paths_isolated=True,existing_ROM_overwrite_refused=True))
    print('IDIV verdict regression PASS:',len(valid),'valid ROM profiles,',len(negatives),'rejected false-pass controls',flush=True)
if __name__=='__main__':main()
