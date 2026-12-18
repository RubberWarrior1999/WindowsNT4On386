"""Immutable v51 evidence, extending the v50 sealed chain without changing it."""
from v50_common import ROOT, REF, Path, read, sha, put, pe, json, os, sys, struct
import hashlib
OUT=ROOT/'performance-v51'
PREV=ROOT/'performance-v50'

def emit(name,value):
    put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))

def expected_parent():
    rows={str(Path(r['path']).resolve()):r['sha256'] for r in read(PREV/'preservation-after.json')['rows']}
    for row in read(PREV/'EVIDENCE-SEAL.json')['artifacts']:
        rows[str((ROOT/row['path']).resolve())]=row['sha256']
    for name in ['EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json']:
        rows[str(PREV/name)]=sha(PREV/name)
    return rows

def preserve(stage):
    expected=expected_parent();cache={}
    for i,(filename,digest) in enumerate(sorted(expected.items())):
        path=Path(filename);info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==digest,filename
        if i and i%2000==0:print('Protected evidence verified',i,'/',len(expected),flush=True)
    result=dict(passed=True,inherited_protected_hashes=3364,
        parent_v50_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
        protected_paths=len(expected),unique_files_hashed=len(cache),
        expectation_sha256=hashlib.sha256(json.dumps(expected,sort_keys=True).encode()).hexdigest())
    if stage!='before':assert result==read(OUT/'preservation-before.json')
    emit('preservation-'+stage+'.json',result);print(result,flush=True)

if __name__=='__main__':preserve(sys.argv[1]if len(sys.argv)>1 else'before')
