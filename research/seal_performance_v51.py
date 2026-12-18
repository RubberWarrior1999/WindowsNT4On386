from v51_common import *
import shutil

EXCLUDED={'EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json','FINAL-RECEIPT.json'}

def artifacts():
    paths=[p for p in OUT.rglob('*')if p.is_file()and p.name not in EXCLUDED and not p.name.endswith('.publishing')]
    paths.extend(p for p in ROOT.glob('*v51*')if p.is_file())
    return sorted(set(paths),key=lambda p:str(p.relative_to(ROOT)).lower())

def seal():
    assert not(OUT/'active-vm.lock').exists()and read(OUT/'validation.json')['passed']
    rows=[];cache={}
    for i,path in enumerate(artifacts()):
        info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        rows.append(dict(path=str(path.relative_to(ROOT)),bytes=info.st_size,sha256=cache[key]))
        if i and i%500==0:print('Sealed artifacts',i,flush=True)
    emit('EVIDENCE-SEAL.json',dict(revision='NT4 Performance v51',parent_v50_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
        protected_parent_verification_sha256=sha(OUT/'preservation-after.json'),artifacts=rows,
        unique_files_hashed=len(cache),negative_and_incomplete_evidence_included=True,
        excluded_receipts=sorted(EXCLUDED),no_disk_or_binary_copies_in_documentation_ZIP=True))
    print('v51 seal',sha(OUT/'EVIDENCE-SEAL.json'),len(rows),'artifacts',flush=True)

def verify(record=False):
    seal=read(OUT/'EVIDENCE-SEAL.json');assert seal['parent_v50_seal_sha256']==sha(PREV/'EVIDENCE-SEAL.json')
    cache={}
    for row in seal['artifacts']:
        path=ROOT/row['path'];info=path.stat();key=(info.st_dev,info.st_ino)
        assert info.st_size==row['bytes']
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==row['sha256'],str(path)
    result=dict(passed=True,seal_sha256=sha(OUT/'EVIDENCE-SEAL.json'),artifacts=len(seal['artifacts']),unique_files_hashed=len(cache))
    if record:emit('SEAL-VERIFICATION.json',result)
    if (OUT/'FINAL-RECEIPT.json').exists():
        for row in read(OUT/'FINAL-RECEIPT.json')['artifacts']:assert sha(OUT/row['path'])==row['sha256']
    print('v51 seal verification',result,flush=True)

def receipt():
    import storage_v51
    assert read(OUT/'SEAL-VERIFICATION.json')['passed']
    value=storage_v51.physical_total();free=shutil.disk_usage(ROOT).free
    emit('storage-final-after-seal.json',dict(global_free_bytes=free,v51_scoped_physical_data_bytes=value,
        net_scoped_growth_bytes=value-read(OUT/'storage-initial.json')['v51_physical_bytes'],
        growth_budget_bytes=10_000_000_000,operational_reserve_bytes=25_000_000_000,
        peak_details='storage-closure-analysis.json',receipt_bytes_covered_by_50MB_bookkeeping_margin=True,
        other_projects_disk_changes_not_attributed=True))
    names=['EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json','INFORME-ES.md','REPRODUCIR-ES.md','validation.json']
    emit('FINAL-RECEIPT.json',dict(revision='v51',artifacts=[dict(path=name,sha256=sha(OUT/name))for name in names],
        receipt_self_hash_not_embedded=True,no_VM_active=not(OUT/'active-vm.lock').exists()))
    print('FINAL RECEIPT SHA256',sha(OUT/'FINAL-RECEIPT.json'),'final free',free,'own data',value,flush=True)

if __name__=='__main__':
    action=sys.argv[1]if len(sys.argv)>1 else'verify'
    {'seal':seal,'verify':verify,'record':lambda:verify(True),'receipt':receipt}[action]()
