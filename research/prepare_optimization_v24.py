"""Named isolated NT4 clones; original v19/v20 disks and configs are read only."""
from build_optimization_v24 import *
from prepare_v22_guest import replace_file
from inspect_installed_boot import FAT16
import prepare_cas_lab as prep
import shutil

def main(kind):
    assert kind in ['full','base','native486','arithmetic','compact','compact486','compact2','compact2native486'];suffix={'full':'v24full386','base':'v24base386','native486':'v24full486','arithmetic':'v24arith386','compact':'v24compact386','compact486':'v24compact486','compact2':'v24compact2-386','compact2native486':'v24compact2-486'}[kind];folder=DEST/'lab'/kind;folder.mkdir(parents=True,exist_ok=True);(folder/'user').mkdir(exist_ok=True)
    src=OUT/'source' if kind in ['base','compact','compact486','compact2','compact2native486'] else DEST/'arithmetic' if kind=='arithmetic' else DEST/'full';meta={};fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img')
    for name,relative,key in [('ntoskrnl.exe','ntoskrnl.exe','kernel'),('kernel32.dll','user/kernel32.dll','user')]:
        data=(src/name).read_bytes() if name=='ntoskrnl.exe' else (ROOT/'kernel-386-v20/user/kernel32.dll').read_bytes();(folder/relative).write_bytes(data)
        meta[key]=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/'+name.upper())),output_sha256=core.sha(data))
    logon=(DEST/'lab/winlogon.exe').read_bytes();(folder/'user/winlogon.exe').write_bytes(logon);lm=dict(source_sha256=core.sha(fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')),output_sha256=core.sha(logon));fs.close()
    (folder/'cas-study.json').write_text(json.dumps(meta));(folder/'benchmark.json').write_text(json.dumps(lm));prep.OUT=folder;sys.argv=[sys.argv[0],'arith-v23-'+suffix];prep.main(baseline_config='86box-v19.cfg')
    vm=ROOT/'vm'/('arith-v23-'+suffix);disk=vm/'disk-cas-lab.img';files=[]
    for name in ['win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','msvcrt.dll','afd.sys','ntfs.sys']:
        key='up-win32k.sys' if name=='win32k.sys' else name;graphics='no-growth-graphics-r2' if kind.startswith('compact2') else 'no-growth-graphics';payload=((DEST/graphics/key) if kind.startswith('compact') and name in ['win32k.sys','vga.dll'] else (src/key)).read_bytes();guest='/WINNT/SYSTEM32/'+('DRIVERS/' if name in ['vga.sys','videoprt.sys','afd.sys','ntfs.sys'] else '')+name.upper()
        replace_file(disk,guest,payload);files.append(dict(module=key,guest=guest,sha256=core.sha(payload)))
    (folder/'files.json').write_text(json.dumps(files,indent=2)+'\n');print(kind,'private functional cohort ready',flush=True)

if __name__=='__main__':main(sys.argv[1])
