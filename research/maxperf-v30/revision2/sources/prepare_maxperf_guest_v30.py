"""Only disposable explicit-name VM clones; active disks and ISOs remain untouched."""
from build_maxperf_v30 import *
from prepare_v22_guest import replace_file
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep
def main(kind):
    assert kind in ['386','486','strict386','strict486'];root=ROOT/'maxperf-v30/revision2';folder=root/'lab'/kind;assert not folder.exists();folder.mkdir(parents=True);(folder/'user').mkdir();profile='486' if kind.endswith('486') else '386';source=ROOT/'boolean-v25/full' if kind.startswith('strict') else root/('profile'+profile)/'full';fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');meta={}
    for name,rel,key in [('ntoskrnl.exe','ntoskrnl.exe','kernel'),('kernel32.dll','user/kernel32.dll','user')]:
        payload=(source/name).read_bytes() if key=='kernel' else (ROOT/'kernel-386-v20/user/kernel32.dll').read_bytes();(folder/rel).write_bytes(payload);meta[key]=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/'+name.upper())),output_sha256=core.sha(payload))
    worker=(ROOT/'boolean-v25/lab/winlogon.exe').read_bytes();(folder/'user/winlogon.exe').write_bytes(worker);wm=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=core.sha(worker));fs.close();(folder/'cas-study.json').write_text(json.dumps(meta));(folder/'benchmark.json').write_text(json.dumps(wm));prep.OUT=folder;vmname='arith-v23-maxperf30-r2-'+kind;sys.argv=[sys.argv[0],vmname];prep.main(baseline_config='86box-v19.cfg');disk=ROOT/'vm'/vmname/'disk-cas-lab.img';files=[]
    for name in ['win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll','afd.sys','ntfs.sys']:
        key='up-win32k.sys' if name=='win32k.sys' else name;payload=(source/key).read_bytes();guest='/WINNT/SYSTEM32/'+('DRIVERS/' if name in ['vga.sys','videoprt.sys','afd.sys','ntfs.sys'] else '')+name.upper();replace_file(disk,guest,payload);files.append(dict(module=key,guest=guest,sha256=core.sha(payload)))
    (folder/'files.json').write_text(json.dumps(files,indent=2)+'\n');print('Disposable max-performance clone ready',kind,flush=True)
if __name__=='__main__':main(sys.argv[1])
