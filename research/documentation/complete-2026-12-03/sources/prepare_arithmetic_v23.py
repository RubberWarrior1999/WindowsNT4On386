"""Clone the retained baseline, then install exact v22 or size-neutral v23 PEs."""
from arithmetic_v23 import *
from arithmetic_guest_v23 import LAB
from prepare_v22_guest import replace_file
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep
import shutil


def main(kind):
    assert kind in ['base386','base2386','new386','new486']
    folder=LAB/kind;folder.mkdir(exist_ok=True);(folder/'user').mkdir(exist_ok=True)
    src=OUT/('source' if kind.startswith('base') else 'gated');m={}
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img')
    for name,rel,key in [('ntoskrnl.exe','ntoskrnl.exe','kernel'),('kernel32.dll','user/kernel32.dll','user')]:
        data=(src/name).read_bytes() if name=='ntoskrnl.exe' else (ROOT/'kernel-386-v20/user/kernel32.dll').read_bytes()
        (folder/rel).write_bytes(data);m[key]=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/'+name.upper())),output_sha256=core.sha(data))
    logon=(LAB/'winlogon.exe').read_bytes();(folder/'user/winlogon.exe').write_bytes(logon)
    lm=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=core.sha(logon));fs.close()
    (folder/'cas-study.json').write_text(json.dumps(m));(folder/'benchmark.json').write_text(json.dumps(lm))
    prep.OUT=folder;sys.argv=[sys.argv[0],'arith-v23-'+kind];prep.main(baseline_config='86box-v19.cfg')
    disk=ROOT/'vm'/('arith-v23-'+kind)/'disk-cas-lab.img'
    files=[]
    for name in ['win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll']:
        key='up-win32k.sys' if name=='win32k.sys' else name;data=(src/key).read_bytes()
        guest='/WINNT/SYSTEM32/'+('DRIVERS/' if name in ['vga.sys','videoprt.sys'] else '')+name.upper()
        replace_file(disk,guest,data);files.append(dict(name=name,sha256=core.sha(data)))
    (folder/'files.json').write_text(json.dumps(files,indent=2)+'\n');print(kind,'all prioritized installed modules ready',flush=True)


if __name__=='__main__':main(sys.argv[1])
