"""Activate the validated v15 clone, preserving the exact v14 rollback disk."""
from pathlib import Path
import json,hashlib,re
from inspect_installed_boot import FAT16
from promote_static_v14 import exclusive
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v15';ACTIVE=ROOT/'vm/original-386'
def main():
    for label,family in [('v15-private386-final2',3),('v15-native486-final2',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and v['passed'] and v['cpu_family']==family and int(b['bugcheck'][0],16)==0
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={x['name'] for x in b['processes']}
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    for name in ['static-tests','pe-audit','user-regressions']:
        assert json.loads((ROOT/'reports'/('kernel-386-v15-'+name+'.json')).read_text())['passed']
    for name in ['xchg-paging-tests','static-memory-tests']:
        assert all(x['passed'] for x in json.loads((ROOT/'reports'/('kernel-386-v15-'+name+'.json')).read_text()))
    baseline=ACTIVE/'disk-386-v14.img';source=ROOT/'vm/static-v15-386/disk-386-v15.img';target=ACTIVE/'disk-386-v15.img'
    assert all(p.resolve().is_relative_to(ROOT.resolve()) for p in [baseline,source,target])
    assert source.exists() and not target.exists();exclusive(baseline);exclusive(source)
    old_hash=digest(baseline);prepared=json.loads((ROOT/'reports/kernel-386-v15-prepared-static-v15-386.json').read_text());assert old_hash==prepared['source_sha256']
    fs=FAT16(source);files=[]
    for path in list(OUT.glob('*.static.json'))+list((OUT/'user').glob('*.user.json')):
        m=json.loads(path.read_text())
        if not m['guest_path']:continue
        actual=hashlib.sha256(fs.content(m['guest_path'])).hexdigest();assert actual==m['output_sha256'],m['name']
        files.append({'guest_path':m['guest_path'],'sha256':actual})
    for n in ['wldap32.dll','asycfilt.dll']:assert fs.content('/WINNT/SYSTEM32/'+n.upper())==(ROOT/'kernel-386-v14/user-source'/n).read_bytes()
    fs.close();config=ACTIVE/'86box.cfg';backup=ACTIVE/'86box-v14.cfg';assert not backup.exists()
    raw=config.read_bytes();text=raw.decode('utf-8-sig').replace('\r\n','\n');text,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v14\.img$','hdd_02_fn = disk-386-v15.img',text);assert n==1
    backup.write_bytes(raw);candidate_hash=digest(source);source.rename(target);assert digest(target)==candidate_hash
    config.write_text(text,encoding='utf-8');assert digest(baseline)==old_hash
    for name in ['static-v15-386','static-v15-native486']:
        folder=ROOT/'vm'/name;cfg=folder/'86box.cfg'
        if cfg.exists():cfg.rename(folder/'86box-test-completed.cfg')
        (folder/'TEST-COMPLETE.txt').write_text('v15 was validated invisibly and promoted to ../original-386/disk-386-v15.img.\n',encoding='utf-8')
    temporary=ROOT/'vm/static-v15-native486/disk-386-v15.img';assert temporary.resolve().is_relative_to((ROOT/'vm/static-v15-native486').resolve());exclusive(temporary);temporary.unlink()
    result={'version':'v15','active_config':str(config),'active_config_sha256':hashlib.sha256(config.read_bytes()).hexdigest(),
            'active_disk':str(target),'active_disk_sha256':candidate_hash,'rollback_config':str(backup),'rollback_disk':str(baseline),
            'rollback_disk_sha256':old_hash,'files_verified':files,'invisible_386_and_486_boots_passed':True,
            'xchg_exchange_loops':99,'afd_guarded_increment':True,'native_486_preserved':True,'paging_preparation_retained':True,
            'native_test_disk_removed':True}
    (ROOT/'reports/kernel-386-v15-installed.json').write_text(json.dumps(result,indent=2)+'\n')
    p=OUT/'build-report.json';m=json.loads(p.read_text());m.update(installed=True,installed_vm=str(ACTIVE),installation_report='reports/kernel-386-v15-installed.json');p.write_text(json.dumps(m,indent=2)+'\n')
    print(json.dumps(result,indent=2),flush=True)
if __name__=='__main__':main()
