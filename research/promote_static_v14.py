"""Promote the validated clone, retaining the definitive v13 disk and config."""
from pathlib import Path
import json,hashlib,re,ctypes as C
from ctypes import wintypes as W
from inspect_installed_boot import FAT16
from prepare_static_vm_v14 import digest
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v14';VM=ROOT/'vm/original-386'

def exclusive(path):
    k=C.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[W.LPCWSTR,W.DWORD,W.DWORD,C.c_void_p,W.DWORD,W.DWORD,W.HANDLE];k.CreateFileW.restype=W.HANDLE
    k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
    h=k.CreateFileW(str(path),0x80000000,0,None,3,0,None)
    if h==C.c_void_p(-1).value:raise C.WinError(C.get_last_error())
    assert k.CloseHandle(h)

def main():
    for label,family in [('v14-private386-fat-final',3),('v14-native486-final',4)]:
        b=json.loads((ROOT/'reports'/label/'result.json').read_text())
        v=json.loads((ROOT/'reports'/label/'static-runtime-integrity.json').read_text())
        assert int(b['bugcheck'][0],16)==0 and b['static_helper_exact'] and b['invisible']
        assert v['passed'] and v['nt_cpu_family']==family
        names={x['name'] for x in b['processes']}
        assert {'csrss.exe','winlogon.exe','services.exe','lsass.exe'}<=names
        if family==3:assert b['logon_subsystem_observed_seconds']>=90
    for report in ['kernel-386-v14-metadata-tests.json','kernel-386-v14-user-regressions.json']:
        assert json.loads((ROOT/'reports'/report).read_text())['passed']
    assert all(x['passed'] for x in json.loads((ROOT/'reports/kernel-386-v14-user-bswap-tests.json').read_text()))
    source=ROOT/'vm/static-v14-386/disk-386-v14.img';target=VM/'disk-386-v14.img';original=VM/'disk-386-v13.img'
    for path in [source,target,original]:assert path.resolve().is_relative_to(ROOT.resolve())
    assert not target.exists() and source.is_file()
    old_hash=digest(original);assert old_hash=='551b070c553ca8716f42b0c6da17f00931723f0ad7605bc12d466a084f2b07bb'
    fs=FAT16(source);files=[]
    for p in list(OUT.glob('*.static.json'))+list((OUT/'user').glob('*.user.json')):
        m=json.loads(p.read_text())
        if not m['guest_path']:continue
        h=hashlib.sha256(fs.content(m['guest_path'])).hexdigest();assert h==m['output_sha256'],m['name']
        files.append({'guest_path':m['guest_path'],'sha256':h})
    for name in ['wldap32.dll','asycfilt.dll']:
        assert fs.content('/WINNT/SYSTEM32/'+name.upper())==(OUT/'user-source'/name).read_bytes()
    fs.close();exclusive(source);exclusive(original)
    candidate_hash=digest(source);cfg=VM/'86box.cfg';config=cfg.read_text(encoding='utf-8-sig');backup=VM/'86box-v13.cfg'
    assert not backup.exists()
    changed,n=re.subn(r'(?m)^hdd_02_fn = disk-386-v13\.img$', 'hdd_02_fn = disk-386-v14.img',config)
    assert n==1
    backup.write_bytes(cfg.read_bytes());source.rename(target);assert digest(target)==candidate_hash
    cfg.write_text(changed,encoding='utf-8');assert digest(original)==old_hash
    # Deactivate our completed test configs so they cannot open missing images.
    for name in ['static-v14-386','static-v14-native486']:
        folder=ROOT/'vm'/name;testcfg=folder/'86box.cfg'
        if testcfg.exists():testcfg.rename(folder/'86box-test-completed.cfg')
        (folder/'TEST-COMPLETE.txt').write_text('Validated v14 was promoted to ../original-386/disk-386-v14.img.\nReports are in ../../reports/v14-private386-final and v14-native486-final.\n',encoding='utf-8')
    disposable=ROOT/'vm/static-v14-native486/disk-386-v14.img'
    assert disposable.resolve().is_relative_to((ROOT/'vm/static-v14-native486').resolve())
    exclusive(disposable);disposable.unlink()
    report={'version':'v14','active_config':str(cfg),'active_disk':str(target),'active_disk_sha256':candidate_hash,
            'rollback_config':str(backup),'rollback_disk':str(original),'rollback_disk_sha256':old_hash,
            'files_verified':files,'wldap32_and_asycfilt_original':True,'native_test_disk_removed':True,
            'invisible_386_and_486_boots_passed':True}
    (ROOT/'reports/kernel-386-v14-installed.json').write_text(json.dumps(report,indent=2)+'\n')
    b=json.loads((OUT/'build-report.json').read_text());b.update(installed=True,installed_vm=str(VM),installation_report='reports/kernel-386-v14-installed.json')
    (OUT/'build-report.json').write_text(json.dumps(b,indent=2)+'\n')
    print(json.dumps(report,indent=2),flush=True)
if __name__=='__main__':main()
