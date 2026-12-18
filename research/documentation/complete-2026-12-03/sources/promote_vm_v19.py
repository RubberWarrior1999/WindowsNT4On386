"""Promote the validated ADD clone, retaining v18 and all existing CAS paths."""
from pathlib import Path
import json,hashlib,re
import promote_vm_v18 as old
from inspect_installed_boot import FAT16
from promote_static_v14 import exclusive
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v19';ACTIVE=ROOT/'vm/original-386'
def payloads():
    old.OUT=OUT;rows=old.payloads()
    for p in (OUT/'user').glob('*.exchangeadd.json'):
        m=json.loads(p.read_text())
        for guest in m['guest_paths']:rows[guest]=(OUT/'user'/m['name'],m)
    return rows
def main():
    for name in ['exchangeadd-tests','prior-fax-inc-tests','pe-audit','compareexchange-tests']:
        assert json.loads((ROOT/'reports'/('kernel-386-v19-'+name+'.json')).read_text())['passed']
    a=json.loads((ROOT/'reports/kernel-386-v19-exchangeadd-review.json').read_text());assert a['accepted_path_sites']==4
    cas=json.loads((ROOT/'reports/kernel-386-v19-compareexchange-review.json').read_text());assert cas['approved_new_direct_replacements']==0
    assert hashlib.sha256((OUT/'user/kernel32.dll').read_bytes()).hexdigest()==cas['kernel32_sha256']
    for label,family in [('v19-private386-final',3),('v19-native486-final',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and v['passed'] and v['version']=='v19' and v['cpu_family']==family and int(b['bugcheck'][0],16)==0
        assert v['csr_user_cpu_cache_matches'] and v['increment_loaded_module_count']>0 and v['decrement_loaded_module_count']>0
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<={x['name'] for x in b['processes']}
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    source=ROOT/'vm/static-v19-386/disk-386-v19.img';baseline=ACTIVE/'disk-386-v18.img';target=ACTIVE/'disk-386-v19.img'
    for p in [source,baseline,target]:assert p.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists();exclusive(source);exclusive(baseline)
    oldhash=digest(baseline);assert oldhash==json.loads((ROOT/'reports/kernel-386-v18-installed.json').read_text())['active_disk_sha256']
    fs=FAT16(source);files=[]
    for guest,(binary,m) in payloads().items():
        actual=hashlib.sha256(fs.content(guest)).hexdigest();assert actual==m['output_sha256'],guest
        assert hashlib.sha256(binary.read_bytes()).hexdigest()==actual;files.append({'guest_path':guest,'sha256':actual})
    fs.close();cfg=ACTIVE/'86box.cfg';backup=ACTIVE/'86box-v18.cfg';assert not backup.exists()
    raw=cfg.read_bytes();text=raw.decode('utf-8-sig').replace('\r\n','\n');text,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v18\.img$','hdd_02_fn = disk-386-v19.img',text);assert n==1
    newhash=digest(source);backup.write_bytes(raw);source.rename(target);assert digest(target)==newhash
    cfg.write_text(text,encoding='utf-8');assert digest(baseline)==oldhash
    for name in ['static-v19-386','static-v19-native486']:
        vm=ROOT/'vm'/name
        if (vm/'86box.cfg').exists():(vm/'86box.cfg').rename(vm/'86box-test-completed.cfg')
        (vm/'TEST-COMPLETE.txt').write_text('v19 validated invisibly; active disk ../original-386/disk-386-v19.img.\n')
    temp=ROOT/'vm/static-v19-native486/disk-386-v19.img';assert temp.resolve().is_relative_to((ROOT/'vm/static-v19-native486').resolve());exclusive(temp);temp.unlink()
    result={'version':'v19','active_disk':str(target),'active_disk_sha256':newhash,'active_config':str(cfg),
        'rollback_disk':str(baseline),'rollback_sha256':oldhash,'rollback_config':str(backup),'files_verified':files,
        'exchangeadd_reviewed_calls':8,'new_LOCK_ADD_sites':4,'retained_old_value_ExchangeAdd_calls':4,
        'CAS_calls_reviewed':13,'new_CAS_replacements':0,'native_486_plus_preserved':True,'invisible_boots_passed':True,
        'limits':'Idle boots are not a FAX service workload. All four new FAX stubs have separate final-code CPL3 tests; CAS paths are unchanged.'}
    (ROOT/'reports/kernel-386-v19-installed.json').write_text(json.dumps(result,indent=2)+'\n')
    p=OUT/'build-report.json';m=json.loads(p.read_text());m.update(installed=True,installed_vm=str(ACTIVE),installation_report='reports/kernel-386-v19-installed.json');p.write_text(json.dumps(m,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='files_verified'},len(files),'files verified')
if __name__=='__main__':main()
