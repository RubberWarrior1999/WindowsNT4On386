"""Read-only CPU-diagnostic holds in the local NT4 corpus, not inherited RVAs."""
from superopt_v33 import *
from safety_superopt_v33 import diagnostic_regions,diagnostic_gate
from arithmetic_lite_v23 import decode_lite
import bisect

def main():
    rows=[]
    for path in sorted((ROOT/'arithmetic-v23/source').iterdir()):
        if not path.is_file():continue
        raw=path.read_bytes();p,d,protected,reach=decode_lite(raw);addresses=sorted(d.ins);decoded={}
        # Extract only neighborhoods containing native products. No new linear
        # decode is granted code authority, and a signature is only a deny gate.
        for at,(size,mn,op) in d.ins.items():
            if mn not in ['mul','imul']:continue
            candidates=addresses[bisect.bisect_left(addresses,at-96):bisect.bisect_right(addresses,at+48)]
            if not any('417a000' in d.ins[x][2].lower() for x in candidates):continue
            for pc in candidates:decoded[pc]=d[pc]
        regions=diagnostic_regions(p,decoded)
        rows.append(dict(module=path.name,sha256=core.sha(raw),protected_regions=regions,
            recognized_regions_not_exhaustive=True,absence_does_not_approve_function=True,indirect_entries_closed=False))
        print('Diagnostic deny map',path.name,len(regions),flush=True)
    hot=json.loads((DEST/'hot-candidates.json').read_text());transfer=json.loads((DEST/'transfer-candidates.json').read_text());maps={r['module']:r for r in rows}
    for r in hot+transfer:
        r['diagnostic_guard']=diagnostic_gate(r['location'],r['location']+len(bytes.fromhex(r['old'])),maps[r['module']]['protected_regions'])
        if r in hot:
            for a in r['alternatives']:a['diagnostic_admission']=r['diagnostic_guard']['eligible']
    (DEST/'hot-candidates.json').write_text(json.dumps(hot,indent=2)+'\n');(DEST/'transfer-candidates.json').write_text(json.dumps(transfer,indent=2)+'\n')
    (DEST/'diagnostic-map.json').write_text(json.dumps(dict(modules=rows,recognized_patterns='Native multiplication reliability observation and named CPU-identification exports',
        all_unreviewed_routine_purposes_held=True,production_approved=0),indent=2)+'\n')
if __name__=='__main__':main()
