"""Explicit disposable clones for Boolean integration and identical-workload control."""
from build_boolean_v25 import *
from prepare_v22_guest import replace_file
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep

def main(kind):
    assert kind in ['new386','new486','control386','new386r2','new486r2','control386r2'];suffix={'new386':'v25bool386','new486':'v25bool486','control386':'v25boolcontrol386','new386r2':'v25bool-r2-386','new486r2':'v25bool-r2-486','control386r2':'v25bool-r2-control386'}[kind];folder=DEST/'lab'/kind;assert not folder.exists();folder.mkdir();(folder/'user').mkdir()
    src=ROOT/'optimization-v24/full' if kind.startswith('control') else DEST/'full';fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');meta={}
    for name,rel,key in [('ntoskrnl.exe','ntoskrnl.exe','kernel'),('kernel32.dll','user/kernel32.dll','user')]:
        payload=(src/name).read_bytes() if name=='ntoskrnl.exe' else (ROOT/'kernel-386-v20/user/kernel32.dll').read_bytes();(folder/rel).write_bytes(payload);meta[key]=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/'+name.upper())),output_sha256=core.sha(payload))
    worker=(DEST/'lab/winlogon.exe').read_bytes();(folder/'user/winlogon.exe').write_bytes(worker);wm=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=core.sha(worker));fs.close();(folder/'cas-study.json').write_text(json.dumps(meta));(folder/'benchmark.json').write_text(json.dumps(wm));prep.OUT=folder;sys.argv=[sys.argv[0],'arith-v23-'+suffix];prep.main(baseline_config='86box-v19.cfg')
    disk=ROOT/'vm'/('arith-v23-'+suffix)/'disk-cas-lab.img';files=[]
    for name in ['win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll','afd.sys','ntfs.sys']:
        key='up-win32k.sys' if name=='win32k.sys' else name;payload=(src/key).read_bytes();guest='/WINNT/SYSTEM32/'+('DRIVERS/' if name in ['vga.sys','videoprt.sys','afd.sys','ntfs.sys'] else '')+name.upper();replace_file(disk,guest,payload);files.append(dict(module=key,guest=guest,sha256=core.sha(payload)))
    (folder/'files.json').write_text(json.dumps(files,indent=2)+'\n');print(kind,'Boolean clone ready',flush=True)

if __name__=='__main__':main(sys.argv[1])
