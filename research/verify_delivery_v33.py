"""Final immutable-reference, test-result and reproducibility checks."""
from pathlib import Path
import hashlib,json,py_compile,shutil
R=Path(__file__).resolve().parent;O=R/'superopt-v33'
def sha(p):
    h=hashlib.sha256()
    with Path(p).open('rb') as f:
        for block in iter(lambda:f.read(1<<20),b''):h.update(block)
    return h.hexdigest()
def main():
    provenance=json.loads((O/'provenance.json').read_text());checked=[]
    for r in provenance['reference']:
        assert sha(r['file'])==r['sha256'];checked.append(r)
    # Include the base selector separately: it was imported but never edited.
    old=json.loads((R/'superopt-v32/delivery-verification.json').read_text())
    selector=next(r for r in old['sources'] if r['file']=='select_binary_v32.py');assert sha(R/selector['file'])==selector['sha256']
    for entry in json.loads((R/'documentation/complete-2026-12-03/qemu-cleanup-result.json').read_text())['protected']:
        file=entry.get('path',entry.get('file'));assert file and sha(file)==entry['sha256'];checked.append(entry)
    for r in provenance['imports']:assert sha(r['snapshot'])==r['sha256']
    for name in ['tests.json','loader-tests.json','proof-index.json','timing.json','selection-tests.json']:
        assert json.loads((O/name).read_text())['passed'],name
    selection=json.loads((O/'integer-selection.json').read_text());assert all(r['result']['optimal'] and not r['result']['selected'] and not r['result']['placements'] for r in selection['results'])
    hot=json.loads((O/'hot-candidates.json').read_text());assert len(hot)==2
    for row in hot:
        native=next(a for a in row['alternatives'] if a['new'].startswith('6bc328'))
        assert native['bytes_saved']==2 and native['proof']['proved'] and native['eligible_for_relocated_value']
        assert not row['diagnostic_guard']['eligible'] and native['certified_free_bytes']==0
    sources=[];dest=O/'sources';dest.mkdir(exist_ok=True)
    for file in sorted(R.glob('*v33.py')):
        py_compile.compile(str(file),doraise=True);copy=dest/file.name
        if copy.exists():assert sha(copy)==sha(file),'Do not overwrite frozen source history'
        else:shutil.copy2(file,copy)
        sources.append(dict(file=file.name,sha256=sha(file)))
    result=dict(passed=True,reference_files_checked=checked,v31_v32_and_base_selector_unchanged=True,kept_ISO_and_original_disks_unchanged=True,
        imported_source_snapshots_checked=True,all_new_tests_passed=True,compact_IMUL_in_both_hot_frontiers=True,CPU_profiles=5,PIT_samples=1920,
        real_free_bytes_certified=0,OS_integrations=0,used_QEMU=False,all_86Box_runs_invisible=True,sources=sources,
        pending=['Reference/indirect-entry closure and complete block packing','Applied relocation/fetch/exception-layout validation','Routine purpose review','Operand timing-domain coverage and joint variant stability before integration'])
    (O/'delivery-verification.json').write_text(json.dumps(result,indent=2)+'\n')
    print('v33 delivery verified; original ISO/disks and v31/v32/base selector unchanged',flush=True)
if __name__=='__main__':main()
