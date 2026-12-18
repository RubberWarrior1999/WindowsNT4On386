"""Activate the verified normal v20 disk; retain byte-exact v19 rollback."""
from kernel_cas_v20 import *
from prepare_static_vm_v14 import digest
from promote_static_v14 import exclusive
from inspect_installed_boot import FAT16
import promote_vm_v19 as old
def main():
    for name in ['cas-tests','pe-audit','guest-validation']:assert json.loads((OUT/(name+'.json')).read_text())['passed']
    for label,family in [('v20-private386-final',3),('v20-native486-final2',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text());r=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert b['invisible'] and b['bugcheck']==['0x0']*5 and r['passed'] and r['version']=='v20' and r['cpu_family']==family
        assert r['cas_kernel_exact_ranges']==5 and r['cas_cpu_admission']==(1 if family==3 else 0)
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    active=ROOT/'vm/original-386';source=ROOT/'vm/static-v20-386/disk-cas-lab.img';baseline=active/'disk-386-v19.img';target=active/'disk-386-v20.img'
    for p in [source,baseline,target]:assert p.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists();exclusive(source);exclusive(baseline)
    before=digest(baseline);assert before=='e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744'
    old.OUT=OUT;fs=FAT16(source);basefs=FAT16(baseline);files=[]
    for guest,(binary,m) in old.payloads().items():
        actual=sha(fs.content(guest));assert actual==m['output_sha256']==sha(binary.read_bytes()),guest;files.append(dict(guest_path=guest,sha256=actual))
    assert fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')==basefs.content('/WINNT/SYSTEM32/WINLOGON.EXE'),'Diagnostic WINLOGON must not be installed'
    fs.close();basefs.close()
    cfg=active/'86box.cfg';backup=active/'86box-v19.cfg';assert not backup.exists();raw=cfg.read_bytes();text=raw.decode('utf-8-sig')
    assert text.count('hdd_02_fn = disk-386-v19.img')==1;text=text.replace('hdd_02_fn = disk-386-v19.img','hdd_02_fn = disk-386-v20.img')
    target_hash=digest(source);backup.write_bytes(raw);source.rename(target);assert digest(target)==target_hash
    cfg.write_text(text,encoding='utf-8');assert digest(baseline)==before
    report=dict(version='v20',active_disk=str(target),active_disk_sha256=target_hash,rollback_disk=str(baseline),rollback_sha256=before,rollback_config=str(backup),
        files_verified=files,only_new_changed_binaries=['ntoskrnl.exe','kernel32.dll'],unmodified_winlogon=True,invisible_boots_passed=True,
        access_error_cow_thread_tests_passed=True,native_486_plus_preserved=True)
    (ROOT/'reports/kernel-386-v20-installed.json').write_text(json.dumps(report,indent=2)+'\n')
    for name in ['cas.json','build-report.json']:
        path=OUT/name;m=json.loads(path.read_text());m.update(installed=True,installed_vm=str(active),installation_report='reports/kernel-386-v20-installed.json');path.write_text(json.dumps(m,indent=2)+'\n')
    print('v20 activated; v19 retained:',target_hash,len(files),'payload paths verified')
if __name__=='__main__':main()
