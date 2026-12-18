"""Refresh native results after analyzer changes without rescanning 638 user PEs."""
import json, collections, csv
from audit_atomic_folds import ROOT, OUT, analyze, sha

def main():
    rows = json.loads((OUT/'sites.json').read_text())
    users = [x for x in rows if x['mode'] == 'user']
    native = []
    for meta in sorted((ROOT/'kernel-386-v15').glob('*.static.json')):
        m = json.loads(meta.read_text())
        known = {x['rva'] for x in m['items'] if x['op'] in ['xadd','cmpxchg']}
        if not known: continue
        already = {x['rva']: 'LOCK ADD' for x in m['direct_optimizations']}
        already.update({x['rva']:x['optimization'] for x in m['operations'] if x.get('optimization')})
        data = (ROOT/'kernel-386-v15/source'/m['name']).read_bytes()
        assert sha(data) == m['source_sha256']
        found, _ = analyze(data,m['name'],m['guest_path'],'kernel',known,already)
        native.extend(found)
        print(m['name'], len(found), flush=True)
    rows = native + users
    assert len(native) == 417 and len(users) == 205
    (OUT/'sites.json').write_text(json.dumps(rows,indent=2)+'\n')
    summary = json.loads((OUT/'summary.json').read_text())
    summary['statuses'] = dict(collections.Counter(x['mode']+':'+x['status'] for x in rows))
    summary['candidate_families'] = dict(collections.Counter(k for x in rows if x['status'] in ['direct_rmw_candidate','xadd_dead_output_candidate'] for k in x.get('alternatives',[])))
    summary['limits'] = ('Decoded candidates are not all confirmed code: executable sections may contain data. '
                         'Only the six manually reviewed user prototypes are tested. '
                         'User symbolic simplification updates after the first scan were not applied to all 638 PEs; '
                         'the KERNEL32 NOP-prefixed exchange loop was reanalyzed separately. '
                         'No dynamic API resolution or integration is claimed.')
    summary['native_refresh_after_symbolic_updates'] = True
    (OUT/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    with (OUT/'sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['module','guest_path','mode','rva_hex','original','locked','status','replacement','argument','alternatives','already_in_v15']
        w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    print(json.dumps({k:v for k,v in summary.items() if k not in ['modules']},indent=2))

if __name__=='__main__':main()
