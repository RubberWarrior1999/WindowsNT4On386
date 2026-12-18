"""Check published path/SHA references, resolving historical checkpoint content.

No theorem solving, guest execution, image restoration or evidence mutation.
"""
from v56_common import *


def main():
    seen={};problems=[];records=0;historical=0
    def check(path,expected,owner,historical_blob=False):
        nonlocal records,historical
        assert isinstance(expected,str)and len(expected)==64,(owner,'invalid digest')
        p=Path(path)
        choices=[p]if p.is_absolute()else[OUT/p,ROOT/p]
        existing=[p for p in choices if p.is_file()]
        if not existing:problems.append(dict(owner=owner,path=path,reason='No referenced file'));return
        matches=[]
        for p in existing:
            key=str(p.resolve())
            if key not in seen:seen[key]=sha(p)
            if seen[key]==expected:matches.append(key)
        if not matches:problems.append(dict(owner=owner,path=path,expected=expected,actual={str(p):seen[str(p.resolve())]for p in existing}));return
        records+=1;historical+=int(historical_blob)
    def walk(v,owner):
        if isinstance(v,list):
            for x in v:walk(x,owner)
        elif isinstance(v,dict):
            if isinstance(v.get('stored_content'),str)and 'sha256'in v:
                check(v['stored_content'],v['sha256'],owner,True)
            elif isinstance(v.get('path'),str)and 'sha256'in v:
                check(v['path'],v['sha256'],owner)
            if isinstance(v.get('query_path'),str)and 'query_sha256'in v:check(v['query_path'],v['query_sha256'],owner)
            for x in v.values():walk(x,owner)
    files=[p for p in OUT.rglob('*.json')if 'content'not in p.relative_to(OUT).parts]
    for p in files:walk(read(p),str(p.relative_to(OUT)))
    result=dict(time_UTC=utcnow(),JSON_files_scanned=len(files),distinct_files_hashed=len(seen),path_hash_records_checked=records,
        historical_CAS_references_checked=historical,problems=problems,passed=not problems,
        current_mutable_docs_not_substituted_for_older_CAS_contents=True,
        checks_path_sha_pairs_not_every_arbitrary_hash_named_metadata_field=True,
        no_accepted_proof_CPU_PIT_OS_replay=True)
    emit(sys.argv[1]if len(sys.argv)>1 else'hash-reference-audit.json',result)
    print('Published reference audit:',records,'records;',len(seen),'distinct files;',len(problems),'problems',flush=True)
    if problems:
        for p in problems[:8]:print(p,flush=True)
        raise SystemExit(1)


if __name__=='__main__':main()
