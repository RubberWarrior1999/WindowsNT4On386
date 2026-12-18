"""Read-only verification; never republishes a historical manifest."""
from v44_common import *

def main():
    cache={};checks=[];seals=[]
    def digest(p):
        p=Path(p).resolve()
        if p not in cache:cache[p]=sha(p)
        return cache[p]
    for row in read(ROOT/'superopt-v40/preservation.json')['checks']:
        p=Path(row['path']);wanted=row.get('expected',row.get('sha256'));checks.append(dict(path=str(p),expected=wanted,actual=digest(p),passed=digest(p)==wanted))
    paths=['superopt-v40/EVIDENCE-SEAL.json','superopt-v41/EVIDENCE-SEAL.json','atomic-ras-v42/EVIDENCE-SEAL.json','atomic-ras-v42/SUPPLEMENT-SEAL.json','superopt-v43/EVIDENCE-SEAL.json']
    for relative in paths:
        p=ROOT/relative;items=read(p)['artifacts'];failures=[]
        for row in items:
            file=Path(row['path']);file=file if file.is_absolute() else ROOT/file
            if not file.is_file()or digest(file)!=row['sha256']:failures.append(str(file))
        seals.append(dict(path=str(p),seal_sha256=digest(p),artifacts=len(items),failures=failures,passed=not failures))
    assert len(checks)==54 and all(x['passed']for x in checks+seals)
    emit('preservation-final.json',dict(protected=checks,seals=seals,passed=True,distinct_files_hashed=len(cache),active_ISO_and_Strict_intact=True,historical_certificates_not_overwritten=True))
    print('V44 preservation PASS',len(checks),'protected references;',len(cache),'distinct hashes',flush=True)

if __name__=='__main__':main()
