"""Independent NT4 v47 publications; historical inputs are read-only."""
from v44_common import ROOT, read, sha, put, pe, Path, json, os, sys, struct
import hashlib
OUT=ROOT/'performance-v47'
REF=ROOT/'performance-v44'
V45=ROOT/'performance-v45'
V46=ROOT/'performance-v46'

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))

def preserve(stage):
    rows=[];cache={}
    def digest(p):
        p=Path(p).resolve()
        if p not in cache:cache[p]=sha(p)
        return cache[p]
    for r in read(V46/'preservation.json')['checks']:
        assert digest(r['path'])==r['sha256'];rows.append(dict(path=r['path'],sha256=r['sha256'],kind='protected-reference'))
    seal=read(V46/'EVIDENCE-SEAL.json')
    for r in seal['artifacts']:
        p=ROOT/r['path'];assert digest(p)==r['sha256'];rows.append(dict(path=str(p),sha256=r['sha256'],kind='v46-evidence'))
    for p in [V46/'EVIDENCE-SEAL.json',V45/'stability-result.json',V45/'multiply-catalog.json',REF/'EVIDENCE-SEAL.json']:
        rows.append(dict(path=str(p),sha256=digest(p),kind='input-publication'))
    if stage!='before':
        before=read(OUT/'preservation-before.json');assert rows==before['rows']
    emit('preservation-'+stage+'.json',dict(passed=True,rows=rows,protected_references=54,v46_artifacts=len(seal['artifacts']),
         distinct_files_hashed=len(cache),ISO_v25_Strict_and_checkpoints_intact=True))
    print('Preservation',stage,'PASS',len(cache),'hashes',flush=True)

if __name__=='__main__':
    OUT.mkdir(exist_ok=True)
    preserve(sys.argv[1] if len(sys.argv)>1 else 'before')
