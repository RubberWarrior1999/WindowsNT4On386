"""V53 publications; v52 and the inherited chain remain immutable."""
import sys
sys.dont_write_bytecode=True
from v52_common import ROOT,REF,Path,read,sha,put,pe,json,os,struct,hashlib
import v52_common as parent
OUT=ROOT/'performance-v53'
PREV=ROOT/'performance-v52'
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))
def expected_parent():
    rows=parent.expected_parent()
    assert sha(PREV/'FINAL-RECEIPT.json')=='5747e801cb81b6b283ca6a59977dd2e1d0a1b66570fcfa468080aa2b10ba4418'
    for row in read(PREV/'FINAL-RECEIPT.json')['artifacts']:assert sha(PREV/row['path'])==row['sha256']
    assert sha(PREV/'EVIDENCE-SEAL.json')=='bc243a936ca8f8c9d731badb1d6e73b503bd6b2362bfb8d7723a1292e57763c7'
    for row in read(PREV/'EVIDENCE-SEAL.json')['artifacts']:
        key=str((ROOT/row['path']).resolve())
        if key in rows:assert rows[key]==row['sha256']
        rows[key]=row['sha256']
    for name in ['EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json','FINAL-RECEIPT.json']:
        rows[str((PREV/name).resolve())]=sha(PREV/name)
    return rows
def preserve(stage):
    expected=expected_parent();cache={}
    for n,(filename,digest)in enumerate(sorted(expected.items())):
        path=Path(filename);info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==digest,filename
        if n and n%2000==0:print('v53 protected paths',n,'/',len(expected),flush=True)
    result=dict(passed=True,protected_paths=len(expected),unique_files_hashed=len(cache),
      inherited_pre_v52_paths=19259,parent_v52_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
      parent_v52_receipt_sha256=sha(PREV/'FINAL-RECEIPT.json'),
      expectation_sha256=hashlib.sha256(json.dumps(expected,sort_keys=True).encode()).hexdigest())
    if stage!='before':assert result==read(OUT/'preservation-before.json')
    emit('preservation-'+stage+'.json',result);print(result,flush=True)
if __name__=='__main__':preserve(sys.argv[1]if len(sys.argv)>1 else'before')
