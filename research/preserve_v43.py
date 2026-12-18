"""Read-only preservation audit of protected NT4 references and historical seals."""
from v43_common import *
import v41_common

def main():
    base=v41_common.preserve();seals=[]
    for path in [ROOT/'superopt-v41/EVIDENCE-SEAL.json',ROOT/'atomic-ras-v42/EVIDENCE-SEAL.json',ROOT/'atomic-ras-v42/SUPPLEMENT-SEAL.json']:
        value=read(path);rows=[]
        for item in value['artifacts']:
            p=Path(item['path']);p=p if p.is_absolute() else ROOT/p;actual=sha(p);rows.append(dict(path=str(p),expected=item['sha256'],actual=actual,passed=actual==item['sha256']))
        seals.append(dict(seal=str(path),seal_sha256=sha(path),artifacts=rows,passed=all(r['passed'] for r in rows)))
    assert all(s['passed'] for s in seals)
    emit('preservation.json',dict(protected=base['protected'],v40_sealed=base['v40_sealed'],historical_seals=seals,passed=True,no_active_ISO_or_Strict_writes=True))
    print('Preserved',len(base['protected']),'protected references,',len(base['v40_sealed']),'v40 artifacts,',[(Path(s['seal']).parent.name,len(s['artifacts']))for s in seals],flush=True)

if __name__=='__main__':main()
