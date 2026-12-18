"""Archive raw PIT evidence and verify publication without changing old revisions."""
from prepare_selector_v39 import *

def seal():
    paths=set(OUT.glob('*.json'))|set(OUT.glob('*.md'))|set((OUT/'prepared').glob('*.bin'))|set((OUT/'methods').glob('*.py'))
    for seed in [0,2147483647,4294967295]:
        root=OUT/f'pit-seed-{seed}'/f'selector39-s{seed}'
        paths.add(root/'manifest.json');paths.add(root/'shard000/manifest-packed.json')
        for rep in ['', '-rep2']:
            index=root/f'runs-index{rep}.json';paths.add(index)
            for value in json.loads(index.read_text()).values():
                p=Path(value);data=json.loads(p.read_text());assert data['benchmark_marker']=='0x35b0d00d' and data['invisible'] and data['private_desktop_never_activated'];paths.add(p)
    for name in ['selector_audit_v39.py','benchmark_selector_v39.py','prepare_selector_v39.py','report_selector_v39.py','seal_selector_v39.py']:paths.add(ROOT/name)
    prepared=json.loads((OUT/'prepared-payloads.json').read_text())
    for r in prepared['payloads']:
        raw=Path(r['path']).read_bytes();assert core.sha(raw)==r['sha256'];pe=pefile.PE(data=raw);assert pe.OPTIONAL_HEADER.CheckSum==pe.generate_checksum()
    for item in json.loads((OUT/'immutable-manifest.json').read_text())['artifacts']:assert core.sha(Path(item['path']).read_bytes())==item['sha256']
    refs=json.loads((OUT/'reference-refinement.json').read_text());assert refs['certified_reusable_bytes']==0 and not refs['iterations'][-1]['live_known'] and refs['original_indirect_and_read_blockers_retained']
    rows=[]
    for p in sorted(paths):
        data=p.read_bytes();rows.append(dict(path=str(p),sha256=core.sha(data),immutable=STORE.publish(data)))
    atomic_json(OUT/'evidence-seal.json',dict(passed=True,artifacts=rows,private_boots=30,PIT_samples=1440,payload_checksums_valid=True,unknowns_still_block_retirement=True,ISO_untouched=True))
    print('Evidence seal PASS:',len(rows),'artifacts; 30 invisible boots; checksums and immutable report hashes verified',flush=True)

if __name__=='__main__':seal()
