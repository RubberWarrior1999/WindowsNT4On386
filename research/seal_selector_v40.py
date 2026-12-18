"""Seal this evidence revision; do not modify guests or promote candidates."""
from pathlib import Path
import hashlib,json,datetime,py_compile,unittest,io,os,tempfile
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'superopt-v40'

def sha(path):
    with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def main():
    target=OUT/'EVIDENCE-SEAL.json'
    assert not target.exists(),'Sealed evidence is immutable; use a new revision'
    status=json.loads((OUT/'VALIDATION-STATUS.json').read_text())
    assert status['certified_reusable_bytes']==0 and not status['production_eligible']
    assert not status['active_ISOs_modified']
    preserve=json.loads((OUT/'preservation.json').read_text())
    assert all(sha(Path(r['path']))==r['expected'] for r in preserve['checks'])
    sources=sorted(set(ROOT.glob('*v40.py'))|set(ROOT.glob('*v40.h')))
    for p in sources:
        if p.suffix=='.py':py_compile.compile(str(p),doraise=True)
    import test_selector_contract_v40
    suite=unittest.defaultTestLoader.loadTestsFromModule(test_selector_contract_v40)
    stream=io.StringIO();run=unittest.TextTestRunner(stream=stream,verbosity=2).run(suite)
    assert run.wasSuccessful(),stream.getvalue()
    paths=set(p for p in OUT.iterdir() if p.is_file() and p.suffix in ['.json','.md'])|set(sources)
    for prefix in ['profiles','other-selector-hypotheses','observer','observer-exceptions','loader-lab-r2','workload-lab-r4','layout-experiments','clock-calibration-direct-model']:
        folder=OUT/prefix
        for p in folder.rglob('*'):
            if not p.is_file() or any(s in ['vm','reports','roms','nvr','__pycache__'] for s in p.relative_to(folder).parts):continue
            if p.suffix.lower() in ['.json','.cfg','.txt','.bin','.exe','.dll','.c','.h','.asm','.obj','.log']:paths.add(p)
    for folder in (OUT/'windows').iterdir():
        if not folder.is_dir():continue
        paths.update(p for p in folder.iterdir() if p.is_file() and p.suffix in ['.json','.cfg','.txt'])
    # Calibration and PIT reports bind their own raw inputs and observer identity.
    for pattern in ['clock-calibration*/result.json','costs-r2/*.json']:
        paths.update(OUT.glob(pattern))
    records=[dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p)) for p in sorted(paths)]
    evidence=dict(created_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        status='EXPERIMENTAL_EVIDENCE_ONLY_NOT_PROMOTED',artifacts=records,
        checks=dict(protected_artifacts=len(preserve['checks']),compiled_Python_sources=sum(p.suffix=='.py' for p in sources),selector_gate_tests=run.testsRun,selector_gate_tests_passed=True,test_output=stream.getvalue()),
        scope='Reports, local v40 sources, candidate binaries, observer identities, calibration/PIT manifests and per-run metadata. VM disks and cumulative raw traces are not independently rehashed by this seal; their existing evidence bindings remain in the run reports.',
        certified_reusable_bytes=0,active_ISOs_modified=False,production_eligible=False)
    descriptor,temp=tempfile.mkstemp(prefix='seal-publication-',suffix='.tmp',dir=OUT)
    try:
        with os.fdopen(descriptor,'w',encoding='utf-8') as f:
            json.dump(evidence,f,indent=2);f.flush();os.fsync(f.fileno())
        # Windows rename within one filesystem is atomic and refuses an
        # existing destination; unlike replace(), a concurrent seal wins intact.
        assert os.name=='nt'
        os.rename(temp,target)
    finally:Path(temp).unlink(missing_ok=True)
    print('Sealed',len(records),'artifacts;',run.testsRun,'gate regressions passed; production remains blocked',flush=True)

if __name__=='__main__':main()
