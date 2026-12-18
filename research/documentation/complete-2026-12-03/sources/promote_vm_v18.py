"""Activate validated v18; retain the byte-exact v17 rollback disk/config."""
from pathlib import Path
import json,hashlib,re
from inspect_installed_boot import FAT16
from promote_static_v14 import exclusive
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v18';ACTIVE=ROOT/'vm/original-386'
def payloads():
    rows={}
    for path in OUT.glob('*.static.json'):
        m=json.loads(path.read_text())
        if m['guest_path']:rows[m['guest_path']]=(OUT/m['name'],m)
    for pattern in ['*.user.json','*.atomic.json','*.increment.json','*.decrement.json']:
        for path in sorted((OUT/'user').glob(pattern)):
            m=json.loads(path.read_text())
            for guest in m.get('guest_paths',[m['guest_path']]):rows[guest]=(OUT/'user'/m['name'],m)
    return rows
def main():
    review=json.loads((ROOT/'reports/kernel-386-v18-decrement-review.json').read_text());assert review['accepted_path_sites']==145
    for name in ['decrement-tests','prior-increment-tests','pe-audit']:
        assert json.loads((ROOT/'reports'/('kernel-386-v18-'+name+'.json')).read_text())['passed']
    tests=json.loads((ROOT/'reports/kernel-386-v18-decrement-tests.json').read_text());assert tests['unique_sites']==143
    assert json.loads((ROOT/'reports/kernel-386-v18-prior-increment-tests.json').read_text())['unique_sites']==197
    assert all(x['passed'] for x in json.loads((ROOT/'reports/kernel-386-v18-user-bswap-tests.json').read_text()))
    for label,family in [('v18-private386-final',3),('v18-native486-final',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and v['passed'] and v['version']=='v18' and v['cpu_family']==family and int(b['bugcheck'][0],16)==0
        assert v['csr_user_cpu_cache_matches'] and v['increment_loaded_module_count']>0 and v['decrement_loaded_module_count']>0
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={x['name'] for x in b['processes']}
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    source=ROOT/'vm/static-v18-386/disk-386-v18.img';baseline=ACTIVE/'disk-386-v17.img';target=ACTIVE/'disk-386-v18.img'
    for p in [source,baseline,target]:assert p.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists();exclusive(source);exclusive(baseline)
    oldhash=digest(baseline);assert oldhash==json.loads((ROOT/'reports/kernel-386-v17-installed.json').read_text())['active_disk_sha256']
    fs=FAT16(source);files=[]
    for guest,(binary,m) in payloads().items():
        actual=hashlib.sha256(fs.content(guest)).hexdigest();assert actual==m['output_sha256'],guest
        assert hashlib.sha256(binary.read_bytes()).hexdigest()==actual
        files.append({'guest_path':guest,'sha256':actual})
    fs.close();cfg=ACTIVE/'86box.cfg';backup=ACTIVE/'86box-v17.cfg';assert not backup.exists()
    raw=cfg.read_bytes();text=raw.decode('utf-8-sig').replace('\r\n','\n')
    text,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v17\.img$','hdd_02_fn = disk-386-v18.img',text);assert n==1
    newhash=digest(source);backup.write_bytes(raw);source.rename(target);assert digest(target)==newhash
    cfg.write_text(text,encoding='utf-8');assert digest(baseline)==oldhash
    for name in ['static-v18-386','static-v18-native486']:
        vm=ROOT/'vm'/name
        if (vm/'86box.cfg').exists():(vm/'86box.cfg').rename(vm/'86box-test-completed.cfg')
        (vm/'TEST-COMPLETE.txt').write_text('v18 validated invisibly; active disk ../original-386/disk-386-v18.img.\n')
    temporary=ROOT/'vm/static-v18-native486/disk-386-v18.img'
    assert temporary.resolve().is_relative_to((ROOT/'vm/static-v18-native486').resolve());exclusive(temporary);temporary.unlink()
    result={'version':'v18','active_disk':str(target),'active_disk_sha256':newhash,'active_config':str(cfg),
        'rollback_disk':str(baseline),'rollback_sha256':oldhash,'rollback_config':str(backup),'files_verified':files,
        'decrement_inventoried_calls':1065,'decrement_path_sites':145,'decrement_unique_sites':143,'decrement_binary_modules':39,
        'decrement_file_paths':41,'retained_original_decrement_calls':920,'native_486_plus_preserved':True,'invisible_boots_passed':True}
    (ROOT/'reports/kernel-386-v18-installed.json').write_text(json.dumps(result,indent=2)+'\n')
    path=OUT/'build-report.json';m=json.loads(path.read_text());m.update(installed=True,installed_vm=str(ACTIVE),installation_report='reports/kernel-386-v18-installed.json');path.write_text(json.dumps(m,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='files_verified'},len(files),'files verified')
if __name__=='__main__':main()
