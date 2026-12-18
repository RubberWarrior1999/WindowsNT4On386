"""Byte/context revalidation of historical user candidates, not proof inheritance."""
from atomic_ras_v42 import *

def main():
    historical=ROOT/'reports/atomic-folds-study/sites.json'
    prior=json.loads(historical.read_text());user=[r for r in prior if r['mode']=='user']
    disk=ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img'
    fs=FAT16(disk);rows=[];cache={}
    try:
        for r in user:
            path=r['guest_path'];key=path.upper()
            match=next((p for p in fs.files if p.upper()==key),None)
            out=dict(module=r['module'],path=path,rva=r['rva'],prior_bytes=r['bytes'],prior_status=r['status'],proof_inherited=False)
            if match is None:out['status']='MODULE_ABSENT'
            else:
                if match not in cache:cache[match]=pefile.PE(data=fs.content(match),fast_load=True)
                p=cache[match];old=bytes.fromhex(r['bytes']);actual=p.get_data(r['rva'],len(old));out['current_bytes']=actual.hex()
                same=actual==old
                context_same=same and all(p.get_data(c['rva'],len(bytes.fromhex(c['bytes'])))==bytes.fromhex(c['bytes']) for c in r.get('context',[]))
                out['status']='SITE_AND_SAVED_CONTEXT_UNCHANGED' if context_same else 'SITE_UNCHANGED_CONTEXT_CHANGED' if same else 'SITE_CHANGED'
            rows.append(out)
    finally:fs.close()
    save('historical-byte-revalidation.json',dict(source=str(historical),source_sha256=sha(historical),rows=rows,status_counts=dict(collections.Counter(r['status'] for r in rows)),integration_eligible=False))
    print(json.dumps(dict(historical_revalidated=len(rows),counts=dict(collections.Counter(r['status'] for r in rows)))))

if __name__=='__main__':main()
