"""Retained baseline CPU samples, explicitly coarse and never transferred to MP."""
from compact_graphics_v24 import *
import csv

def main():
    profiles={}
    for run in [1,2]:
        r=json.loads((ROOT/'reports'/f'optim-v24-base386-run{run}'/'result.json').read_text())
        for p in r['execution_profiles']:
            if any(p[k]!='0x0' for k in ['create_status','start_status','stop_status']):continue
            profiles.setdefault(p['name'],collections.Counter()).update({b['rva']:b['count'] for b in p.get('buckets',[])})
    rows=[]
    def add(key,rva,end,kind,extra=()):
        name=key.removeprefix('up-');covered=name in profiles and key not in ['win32k.sys','ntkrnlmp.exe'];ranges=[(rva,end)]+list(extra)
        selected={b:v for b,v in profiles.get(name,{}).items() if any(a<b+16 and b<z for a,z in ranges)} if covered else {}
        rows.append(dict(module=key,rva=rva,end_rva=end,kind=kind,covered_by_baseline_profile=covered,overlapping_16byte_bucket_samples=sum(selected.values()) if covered else None,exact_instruction_count=False,ranges=[list(v) for v in ranges]))
    for r in json.loads((ROOT/'optimization-v24/arithmetic-sites.json').read_text()):add(r['module'],r['rva'],r['end_rva'],'arithmetic')
    for key,path in META.items():
        m=json.loads(path.read_text())
        for o in m['operations']:add(key,o['rva'],o['rva']+2,'helper '+o['operation'],[(o['stub_rva'],o['stub_rva']+o['stub_size'])])
    for r in json.loads((ROOT/'boolean-v24/partial-mask-exact-candidates.json').read_text())['candidates']:add(r['module'],r['rva'],r['end_rva'],'pending Boolean partial-mask')
    rows.sort(key=lambda r:-(r['overlapping_16byte_bucket_samples'] or 0));folder=ROOT/'optimization-v24'
    result=dict(sites=rows,profile_runs=['optim-v24-base386-run1','optim-v24-base386-run2'],bucket_bytes=16,MP_samples_inferred=False,limits='Overlapping 16-byte buckets from two baseline NT4 offscreen-workload profiles; not exact instruction frequencies. One bucket can overlap several candidates, so row values must not be summed. Uncovered MP/other modules remain null, distinct from observed zero samples. Helper weight includes both source opcode and its original reserved trampoline.')
    (folder/'site-profile-priority.json').write_text(json.dumps(result,indent=2)+'\n')
    with (folder/'site-profile-priority.csv').open('w',newline='') as f:
        fields=['module','rva','end_rva','kind','covered_by_baseline_profile','overlapping_16byte_bucket_samples','exact_instruction_count'];w=csv.DictWriter(f,fieldnames=fields);w.writeheader();w.writerows({k:r[k] for k in fields} for r in rows)
    print('Profile-ranked sites',len(rows),'with positive coarse weight',sum(bool(r['overlapping_16byte_bucket_samples']) for r in rows),flush=True)

if __name__=='__main__':main()
