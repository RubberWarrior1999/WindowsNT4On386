"""Seal the new evidence without duplicating any binary, capture or virtual disk."""
from v52_common import *
from storage_v52 import inventory,current
EXCLUDED={'EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json','FINAL-RECEIPT.json'}
def create():
    assert read(OUT/'validation.json')['passed']and not(OUT/'active-vm.lock').exists()
    paths=[p for p in OUT.rglob('*')if p.is_file()and p.name not in EXCLUDED]
    paths += [p for p in ROOT.glob('*v52*')if p.is_file()]
    rows=[];cache={}
    for path in sorted(set(paths)):
        info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        rows.append(dict(path=str(path.relative_to(ROOT)),bytes=info.st_size,sha256=cache[key]))
    emit('EVIDENCE-SEAL.json',dict(version='NT4 Performance v52',parent_v51_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
      parent_v51_receipt_sha256=sha(PREV/'FINAL-RECEIPT.json'),artifacts=rows,unique_files_hashed=len(cache),
      protected_parent_paths=19259,new_optimization_admitted=False,system_integration=False))
    print('V52 seal created',len(rows),'paths',len(cache),'unique files',flush=True)
def verify():
    seal=read(OUT/'EVIDENCE-SEAL.json');cache={}
    assert seal['parent_v51_seal_sha256']=='2111fbba81c03d9d235c25812e5900b55373ba41a18e261454b3a1d9b607e1ff'
    assert seal['parent_v51_receipt_sha256']=='484320662828e1cf85769a09449bc1f30cbad63dcd6a66dad5852728b27f85d1'
    assert sha(PREV/'EVIDENCE-SEAL.json')==seal['parent_v51_seal_sha256']and sha(PREV/'FINAL-RECEIPT.json')==seal['parent_v51_receipt_sha256']
    for row in seal['artifacts']:
        path=ROOT/row['path'];info=path.stat();key=(info.st_dev,info.st_ino)
        assert info.st_size==row['bytes']
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==row['sha256'],row['path']
    result=dict(passed=True,artifacts=len(seal['artifacts']),unique_files_hashed=len(cache),
      seal_sha256=sha(OUT/'EVIDENCE-SEAL.json'),parent_chain_verified=True,scope='Artifact integrity, not optimization admission')
    emit('SEAL-VERIFICATION.json',result)
    if(OUT/'FINAL-RECEIPT.json').exists():
        receipt=read(OUT/'FINAL-RECEIPT.json')
        for r in receipt['artifacts']:assert sha(OUT/r['path'])==r['sha256'],r['path']
    print('V52 seal verification PASS',result,flush=True)
def receipt():
    inventory('final-after-seal')
    names=['INFORME-ES.md','admission-matrix.json','validation.json','storage-closure-analysis.json',
      'EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json']
    emit('FINAL-RECEIPT.json',dict(version='NT4 Performance v52',parent_v51_receipt_sha256=sha(PREV/'FINAL-RECEIPT.json'),
      artifacts=[dict(path=n,sha256=sha(OUT/n))for n in names],new_optimization_admitted=False,system_integration=False))
    used,_=current();print('Final receipt SHA256',sha(OUT/'FINAL-RECEIPT.json'),'final scoped physical bytes',used,flush=True)
if __name__=='__main__':
    mode=sys.argv[1]if len(sys.argv)>1 else'verify'
    {'create':create,'verify':verify,'receipt':receipt}[mode]()
