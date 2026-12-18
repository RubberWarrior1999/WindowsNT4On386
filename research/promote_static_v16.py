"""Activate the exact validated v16 clone; retain v15 disk and configuration."""
from pathlib import Path
import json,hashlib,re
from inspect_installed_boot import FAT16
from promote_static_v14 import exclusive
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v16';ACTIVE=ROOT/'vm/original-386'
def main():
    for label,family in [('v16-private386-final3',3),('v16-native486-final2',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and v['passed'] and v['version']=='v16' and v['cpu_family']==family and int(b['bugcheck'][0],16)==0
        assert len(v['user_modules'])==2 and all(x['passed'] for x in v['user_modules'])
        assert v['csr_user_cpu_cache_matches']
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={x['name'] for x in b['processes']}
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    for name in ['user-atomic-tests','pe-audit','inline-caller-tests']:
        assert json.loads((ROOT/'reports'/('kernel-386-v16-'+name+'.json')).read_text())['passed']
    baseline=ACTIVE/'disk-386-v15.img';source=ROOT/'vm/static-v16-386/disk-386-v16.img';target=ACTIVE/'disk-386-v16.img'
    for p in [baseline,source,target]:assert p.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists();exclusive(baseline);exclusive(source)
    previous=digest(baseline);assert previous=='68401fc400d5b8ed6598e0344e0afec99564d1d2104147613a59bf13c17d79cb'
    fs=FAT16(source);files=[]
    for path in list(OUT.glob('*.static.json'))+list((OUT/'user').glob('*.user.json'))+list((OUT/'user').glob('*.atomic.json')):
        m=json.loads(path.read_text())
        if not m['guest_path']:continue
        actual=hashlib.sha256(fs.content(m['guest_path'])).hexdigest();assert actual==m['output_sha256'],m['name']
        files.append({'guest_path':m['guest_path'],'sha256':actual})
    for name in ['wldap32.dll','asycfilt.dll']:assert fs.content('/WINNT/SYSTEM32/'+name.upper())==(ROOT/'kernel-386-v14/user-source'/name).read_bytes()
    fs.close();cfg=ACTIVE/'86box.cfg';backup=ACTIVE/'86box-v15.cfg';assert not backup.exists()
    raw=cfg.read_bytes();text=raw.decode('utf-8-sig').replace('\r\n','\n')
    text,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v15\.img$','hdd_02_fn = disk-386-v16.img',text);assert n==1
    backup.write_bytes(raw);current=digest(source);source.rename(target);assert digest(target)==current
    cfg.write_text(text,encoding='utf-8');assert digest(baseline)==previous
    for name in ['static-v16-386','static-v16-native486']:
        vm=ROOT/'vm'/name
        if (vm/'86box.cfg').exists():(vm/'86box.cfg').rename(vm/'86box-test-completed.cfg')
        (vm/'TEST-COMPLETE.txt').write_text('v16 validated invisibly; active disk is ../original-386/disk-386-v16.img.\n')
    temporary=ROOT/'vm/static-v16-native486/disk-386-v16.img'
    assert temporary.resolve().is_relative_to((ROOT/'vm/static-v16-native486').resolve());exclusive(temporary);temporary.unlink()
    report={'version':'v16','active_disk':str(target),'active_disk_sha256':current,'active_config':str(cfg),
            'rollback_disk':str(baseline),'rollback_sha256':previous,'rollback_config':str(backup),
            'files_verified':files,'user_atomic_sites':6,'native_486_plus_preserved':True,
            'kernel_and_drivers_identical_to_v15':True,'invisible_boots_passed':True,
            'limits':'CSRSRV cache verified during both boots. Appended KERNEL32 pages were nonresident in the final idle captures; export execution is covered by CPL3 semantic/protection tests, not proved by these boots.'}
    (ROOT/'reports/kernel-386-v16-installed.json').write_text(json.dumps(report,indent=2)+'\n')
    path=OUT/'build-report.json';m=json.loads(path.read_text());m.update(installed=True,installed_vm=str(ACTIVE),installation_report='reports/kernel-386-v16-installed.json');path.write_text(json.dumps(m,indent=2)+'\n')
    print(json.dumps(report,indent=2))
if __name__=='__main__':main()
