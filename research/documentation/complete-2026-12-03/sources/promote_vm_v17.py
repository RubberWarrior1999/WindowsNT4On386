"""Promote only the validated v17 clone and preserve the v16 rollback image."""
from pathlib import Path
import json,hashlib,re
from inspect_installed_boot import FAT16
from promote_static_v14 import exclusive
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v17';ACTIVE=ROOT/'vm/original-386'
def payloads():
    rows={}
    for path in sorted(OUT.glob('*.static.json')):
        m=json.loads(path.read_text())
        if m['guest_path']:rows[m['guest_path']]=(OUT/m['name'],m)
    for pattern in ['*.user.json','*.atomic.json','*.increment.json']:
        for path in sorted((OUT/'user').glob(pattern)):
            m=json.loads(path.read_text())
            for guest in m.get('guest_paths',[m['guest_path']]):rows[guest]=(OUT/'user'/m['name'],m)
    return rows
def main():
    review=json.loads((ROOT/'reports/kernel-386-v17-increment-review.json').read_text())
    tests=json.loads((ROOT/'reports/kernel-386-v17-increment-tests.json').read_text())
    pe=json.loads((ROOT/'reports/kernel-386-v17-pe-audit.json').read_text())
    assert review['accepted_path_sites']==198 and tests['passed'] and pe['passed']
    assert tests['unique_sites']==pe['unique_sites']==197
    assert all(x['passed'] for x in json.loads((ROOT/'reports/kernel-386-v17-user-bswap-tests.json').read_text()))
    for label,family in [('v17-private386-final',3),('v17-native486-final',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and v['passed'] and v['version']=='v17' and v['cpu_family']==family and int(b['bugcheck'][0],16)==0
        assert v['csr_user_cpu_cache_matches'] and v['increment_loaded_module_count']>0
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={x['name'] for x in b['processes']}
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    source=ROOT/'vm/static-v17-386/disk-386-v17.img';baseline=ACTIVE/'disk-386-v16.img';target=ACTIVE/'disk-386-v17.img'
    for p in [source,baseline,target]:assert p.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists();exclusive(source);exclusive(baseline)
    previous=digest(baseline);assert previous==json.loads((ROOT/'reports/kernel-386-v16-installed.json').read_text())['active_disk_sha256']
    fs=FAT16(source);files=[]
    for guest,(binary,m) in payloads().items():
        actual=hashlib.sha256(fs.content(guest)).hexdigest();assert actual==m['output_sha256'],guest
        assert hashlib.sha256(binary.read_bytes()).hexdigest()==actual
        files.append({'guest_path':guest,'sha256':actual})
    fs.close();cfg=ACTIVE/'86box.cfg';backup=ACTIVE/'86box-v16.cfg';assert not backup.exists()
    raw=cfg.read_bytes();text=raw.decode('utf-8-sig').replace('\r\n','\n')
    text,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v16\.img$','hdd_02_fn = disk-386-v17.img',text);assert n==1
    current=digest(source);backup.write_bytes(raw);source.rename(target);assert digest(target)==current
    cfg.write_text(text,encoding='utf-8');assert digest(baseline)==previous
    for name in ['static-v17-386','static-v17-native486']:
        vm=ROOT/'vm'/name
        if (vm/'86box.cfg').exists():(vm/'86box.cfg').rename(vm/'86box-test-completed.cfg')
        (vm/'TEST-COMPLETE.txt').write_text('v17 validated invisibly; active disk ../original-386/disk-386-v17.img.\n')
    temporary=ROOT/'vm/static-v17-native486/disk-386-v17.img'
    assert temporary.resolve().is_relative_to((ROOT/'vm/static-v17-native486').resolve());exclusive(temporary);temporary.unlink()
    result={'version':'v17','active_disk':str(target),'active_disk_sha256':current,'active_config':str(cfg),
            'rollback_disk':str(baseline),'rollback_sha256':previous,'rollback_config':str(backup),
            'files_verified':files,'increment_path_sites':198,'increment_unique_code_sites':197,'increment_binary_modules':48,
            'increment_module_paths':49,'native_486_plus_original_calls_preserved':True,'invisible_boots_passed':True,
            'limits':'Full-path proof covers EAX/CF until killed and statically known entries. Computed indirect targets and every workload are not exhaustively proved; all new code sites have final-DLL CPL3 semantic/protection tests.'}
    (ROOT/'reports/kernel-386-v17-installed.json').write_text(json.dumps(result,indent=2)+'\n')
    path=OUT/'build-report.json';m=json.loads(path.read_text());m.update(installed=True,installed_vm=str(ACTIVE),installation_report='reports/kernel-386-v17-installed.json');path.write_text(json.dumps(m,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='files_verified'},len(files),'installed files verified')
if __name__=='__main__':main()
