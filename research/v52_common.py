"""Immutable v52 evidence; v51 and all inherited protected data stay untouched."""
from v51_common import ROOT,REF,Path,read,sha,put,pe,json,os,sys,struct,hashlib
import v51_common as parent
OUT=ROOT/'performance-v52'
PREV=ROOT/'performance-v51'

def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode())

def expected_parent():
    rows=parent.expected_parent()
    receipt=read(PREV/'FINAL-RECEIPT.json')
    assert sha(PREV/'FINAL-RECEIPT.json')=='484320662828e1cf85769a09449bc1f30cbad63dcd6a66dad5852728b27f85d1'
    for row in receipt['artifacts']:assert sha(PREV/row['path'])==row['sha256']
    for row in read(PREV/'EVIDENCE-SEAL.json')['artifacts']:rows[str((ROOT/row['path']).resolve())]=row['sha256']
    for name in ['FINAL-RECEIPT.json','EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json']:
        rows[str((PREV/name).resolve())]=sha(PREV/name)
    return rows

def preserve(stage):
    expected=expected_parent();cache={}
    for i,(filename,digest)in enumerate(sorted(expected.items())):
        path=Path(filename);info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==digest,filename
        if i and i%2000==0:print('v52 protected paths verified',i,'/',len(expected),flush=True)
    result=dict(passed=True,protected_paths=len(expected),unique_files_hashed=len(cache),
        inherited_protected_hashes=3364,parent_v51_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
        parent_receipt_sha256=sha(PREV/'FINAL-RECEIPT.json'),
        expectation_sha256=hashlib.sha256(json.dumps(expected,sort_keys=True).encode()).hexdigest())
    if stage!='before':assert result==read(OUT/'preservation-before.json')
    emit('preservation-'+stage+'.json',result);print(result,flush=True)

if __name__=='__main__':preserve(sys.argv[1]if len(sys.argv)>1 else'before')
