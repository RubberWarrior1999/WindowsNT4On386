"""Read-only final lineage, query artifact and storage integrity; no functional replay."""
from v56_common import *
from inspect_installed_boot import FAT16

def main():
    assert not LOCK.exists(),'Do not inspect a mutable disk while its VM runs'
    rows=[];fs=FAT16(WORK/'disk-cas-lab.img')
    try:
        for item in read(ROOT/'performance-v55/system-route-two-cohort-module-integrity.json')['modules']:
            name=item['module'];path='/WINNT/SYSTEM32/'+name;raw=fs.content(path);actual=hashlib.sha256(raw).hexdigest()
            assert actual==item['sha256'],name
            rows.append(dict(module=name,guest_path=path,sha256=actual,bytes=len(raw),unchanged=True))
    finally:fs.close()
    source_rows=[]
    for item in rows:
        path=REF/'sources'/item['module'].lower()
        if not path.exists():
            assert item['module']=='HAL.DLL';path=ROOT/'reports/installed-boot/disk.img-hal.dll'
        actual=sha(path);assert actual==item['sha256'],str(path)
        source_rows.append(dict(path=str(path.relative_to(ROOT)),sha256=actual,unchanged=True))
    protected=[(ROOT/'performance-v54/DDRAW-CONTINUATION-20261209-RECEIPT.json','1817e52213929bae31cc7657ea678c4463acec01e8c1168e93750d70504d3b2b'),
        (ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso','09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606')]
    refs=[]
    for path,expected in protected:
        actual=sha(path);assert actual==expected,str(path);refs.append(dict(path=str(path),sha256=actual,unchanged=True))
    capsule=read(ROOT/'performance-v55/shared-methods-capsule-receipt.json');assert sha(Path(capsule['path']))==capsule['sha256']
    # Check stored query hashes and non-vacuity records without re-running accepted proofs.
    query_refs={};accepted=0;negative=0;unknown=0
    def walk(value):
        nonlocal accepted,negative,unknown
        if isinstance(value,list):
            for v in value:walk(v)
        elif isinstance(value,dict):
            if value.get('accepted')is True and 'entry_domain'in value and 'violation'in value:
                assert value['entry_domain']['status']=='sat'and value['violation']['status']=='unsat';accepted+=1
            if value.get('status')=='COUNTEREXAMPLE':negative+=1
            if str(value.get('status','')).startswith('PENDING_UNKNOWN'):unknown+=1
            if isinstance(value.get('path'),str)and value['path'].endswith('.smt2')and 'sha256'in value:
                path=Path(value['path']);assert sha(path)==value['sha256'],str(path);query_refs[str(path)]=value['sha256']
            if isinstance(value.get('query_path'),str)and value['query_path'].endswith('.smt2')and 'query_sha256'in value:
                path=Path(value['query_path']);assert sha(path)==value['query_sha256'],str(path);query_refs[str(path)]=value['query_sha256']
            for v in value.values():walk(v)
    for path in OUT.rglob('*.json'):
        if 'checkpoints'in path.relative_to(OUT).parts:continue
        walk(read(path))
    emit(sys.argv[1]if len(sys.argv)>1 else'closure-integrity.json',dict(time_UTC=utcnow(),modules=rows,protected_source_modules=source_rows,protected_references=refs,
        method_capsule_hash_unchanged=True,query_artifact_hashes_verified=len(query_refs),
        nonvacuous_accepted_query_records_checked=accepted,counterexample_records_retained=negative,
        pending_unknown_records_retained=unknown,counts_include_references_and_revisions_not_distinct_theorems=True,
        budget=budget(),new_system_patch_integrated=False,ISO_promoted=False,
        accepted_CPU_PIT_OS_tests_not_replayed=True,formal_replay_exception_recorded=True,latest_working_disk_checkpoint=str(max([ROOT/'performance-v55/selected-route-steady386-r2-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json')),key=lambda p:p.stat().st_mtime_ns).relative_to(ROOT))))
    print('Integrity:',len(rows),'unchanged modules;',len(refs),'protected hashes;',len(query_refs),'SMT references checked; storage within contract',flush=True)

if __name__=='__main__':main()
