"""Additional NTOS windows retain exact observed frequencies and CPU routes."""
from ssa_exact_v35 import *
from arithmetic_lite_v23 import decode_lite

def main():
    f=json.loads((DEST/'expanded-frequency-profile-r3.json').read_text());targets=[r for r in f['targets'] if r['module']=='ntoskrnl.exe' and r['kind']=='window-entry' and r.get('frequency_eligible') and r['hits']]
    targets.sort(key=lambda r:(-r['hits'],r['rva']));path=ROOT/'maxperf-v30/revision2/profile386/full/ntoskrnl.exe';raw=path.read_bytes();p,d,protected,reach=decode_lite(raw);cache=Lemmas35();result=[]
    for t in targets:
        if len(result)>=4:break
        at=t['rva'];assert core.sha(raw)==t['source_sha256'];seq=[];pc=at
        for _ in range(32):
            if pc not in d or pc!=at and pc in protected:break
            i=d[pc]
            try:pure(bytes(i.bytes))
            except (ValueError,z.Z3Exception):break
            seq.append(i);pc+=i.size
        if len(seq)<2 or not all(i.address in reach for i in seq):continue
        print('Additional hot NTOS',hex(at),t['hits'],flush=True);stages=[];seen=set()
        for ceiling in [8,16,32]:
            old=b''.join(bytes(i.bytes) for i in seq[:ceiling])
            if old in seen:continue
            seen.add(old);a=synthesize_ssa(old,ceiling,cache);b=stage(old,a['alternatives'],0,cache)
            stages.append(dict(ceiling=ceiling,old=old.hex(),SSA=a,exact=b))
        relocs=[e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type and at<=e.rva<pc]
        result.append(dict(module=t['module'],rva=at,source_sha256=core.sha(raw),profile=t,stages=stages,relocation_fields=relocs,
            relocation_and_loader_application_not_certified=bool(relocs),certified_free_bytes=0,OS_installed=False))
        atomic_json(OUT/'additional-hot-NTOS.json',result)
    print('Additional verified NTOS windows',len(result),flush=True)
if __name__=='__main__':main()
