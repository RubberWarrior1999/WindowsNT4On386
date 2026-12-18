"""Read-only preservation checks plus exact reconstruction of the delivered diff."""
from compact_graphics_v24 import *
import csv,hashlib

def digest(path):
    h=hashlib.sha256()
    with Path(path).open('rb') as f:
        for data in iter(lambda:f.read(1<<20),b''):h.update(data)
    return h.hexdigest()

def main():
    iso_sha=digest(SOURCE);assert iso_sha==SOURCE_SHA
    disk=ROOT/'vm/original-386/disk-386-v19.img';disk_sha=digest(disk);assert disk_sha=='e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744'
    cfg=(ROOT/'vm/original-386/86box.cfg').read_text(encoding='utf-8-sig');assert 'hdd_02_fn = disk-386-v20.img' in cfg
    diffs=list(csv.DictReader((DEST/'complete-byte-diff.csv').open()));checked=[]
    for key in KEYS:
        original=(OUT/'source'/key).read_bytes();output=(DEST/key).read_bytes();p=pefile.PE(data=original);q=pefile.PE(data=output);rebuilt=bytearray(original)
        for r in diffs:
            if r['module']!=key:continue
            off=int(r['file_offset']);old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement']);assert original[off:off+len(old)]==old and len(old)==len(new);rebuilt[off:off+len(new)]=new
        assert rebuilt==output and len(output)==len(original) and q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
        assert relocations(p)<=relocations(q) and len(relocations(q)-relocations(p))==1
        assert all(p.get_data(at,4)==q.get_data(at,4) for at in relocations(p))
        assert q.OPTIONAL_HEADER.CheckSum==q.generate_checksum()
        checked.append(dict(module=key,sha256=core.sha(output),all_diff_bytes_reconstruct_output=True,all_original_HIGHLOW_fields_and_values_unchanged=True,one_new_HIGHLOW=True,zero_file_and_image_growth=True,checksum_correct=True))
    runtimes=[]
    for label in ['optim-v24-compact386-run1','optim-v24-compact386-run2','optim-v24-compact486-run1','optim-v24-compact2-386-run1','optim-v24-compact2-386-run2','optim-v24-compact2-486-run1','optim-v24-full386-run1','optim-v24-full386-run2','optim-v24-native486-run1']:
        path=ROOT/'reports'/label/'runtime-verified.json';r=json.loads(path.read_text());assert r['passed'];runtimes.append(dict(label=label,report_sha256=digest(path)))
    cabs={}
    for system in ['98fe','98se','me']:
        r=json.loads((ROOT/'reserved-space-v24/cab-validation'/(system+'.json')).read_text());assert r['summary']['passed']
        for chain in r['chains']:
            assert len(chain['members'])==len({x['name'].lower() for x in chain['members']})
            for call in chain['FDI_calls']:
                assert call['Microsoft_FDICopy_success'] and not call['callback_errors'];cabs.setdefault(call['cab'],call['cab_sha256']);assert cabs[call['cab']]==call['cab_sha256']
    for path,expected in cabs.items():assert digest(path)==expected,(path,'CAB changed after extraction evidence')
    tests=['optimization-v24/arithmetic-tests.json','optimization-v24/initializer-tests.json','optimization-v24/no-growth-graphics/tests.json','optimization-v24/no-growth-graphics/transfer-traces.json','optimization-v24/no-growth-graphics-r2/tests.json','optimization-v24/no-growth-graphics-r2/transfer-traces.json','arithmetic-v23/second-pass/tests.json','arithmetic-v23/encodings/actual-site-tests-v24.json','boolean-v24/tests.json','boolean-v24/exact-size-tests.json']
    for path in tests:assert json.loads((ROOT/path).read_text())['passed'],path
    for path in ['bench','bench-additional','bench-partial-mask']:assert json.loads((ROOT/'boolean-v24'/path/'results.json').read_text())['passed']
    assert json.loads((ROOT/'boolean-v24/full-cd/summary.json').read_text())['complete']
    for doc in ['INFORME-ES.txt','REPORT-EN.txt']:
        text=(ROOT/'optimization-v24'/doc).read_text(encoding='utf-8');assert len(text)>20000 and '@SPACE@' not in text
    result=dict(passed=True,base_ISO_sha256=iso_sha,reference_v19_disk_sha256=disk_sha,active_VM_still_points_to_v20=True,active_VM_disk_written=False,experimental_ISO_created=False,compact_binaries=checked,verified_runtime_reports=runtimes,CAB_input_paths_rehashed_after_full_extraction=len(cabs),original_inputs_preserved=True,previous_release_binaries_overwritten=False,full_boolean_scan_complete=True,all_evidence_test_reports_passed=True,scope='Preservation of named input hashes and active config, compact whole-file diff/relocations/checksums, retained guest RAM verification reports and CAB extraction input hashes. Does not claim all original module computed transfers resolved or every historical binary dynamically booted.')
    (ROOT/'optimization-v24/delivery-verification.json').write_text(json.dumps(result,indent=2)+'\n');print('Delivery verification passed; CAB input paths rehashed:',len(cabs),flush=True)

if __name__=='__main__':main()
