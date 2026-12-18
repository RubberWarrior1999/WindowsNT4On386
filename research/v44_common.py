"""NT4 v44: isolated evidence destinations and immutable publications."""
from pathlib import Path
import json,hashlib,os,sys,struct
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'performance-v44';OUT.mkdir(exist_ok=True)
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile

def read(p):return json.loads(Path(p).read_text(encoding='utf-8-sig'))
def sha(p):
    with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def put(p,b):
    p=Path(p);p.parent.mkdir(parents=True,exist_ok=True)
    if p.exists():assert p.read_bytes()==b,('immutable publication',p);return
    temp=p.with_name(p.name+'.publishing');assert not temp.exists();temp.write_bytes(b);os.rename(temp,p)
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))
def pe(raw):
    p=pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[0,1,3,5,6,10,13]);return p

LATEST=ROOT/'superopt-v43/windows/am386-dx40-performance-v43-B6/vm'

def extract():
    from inspect_installed_boot import FAT16
    fs=FAT16(LATEST/'disk-cas-lab.img');rows=[]
    try:
        for name in ['KERNEL32.DLL','NTDLL.DLL','CSRSRV.DLL','USER32.DLL','GDI32.DLL','MSVCRT.DLL','WIN32K.SYS','NTOSKRNL.EXE','VGA.DLL','MSVBVM50.DLL','MSVBVM60.DLL']:
            path='/WINNT/SYSTEM32/'+name;raw=fs.content(path);put(OUT/'sources'/name.lower(),raw);rows.append(dict(guest_path=path,sha256=hashlib.sha256(raw).hexdigest(),file=str((OUT/'sources'/name.lower()).relative_to(ROOT))))
        for name in ['VGA.SYS','VIDEOPRT.SYS','NTFS.SYS']:
            path='/WINNT/SYSTEM32/DRIVERS/'+name;raw=fs.content(path);put(OUT/'sources'/name.lower(),raw);rows.append(dict(guest_path=path,sha256=hashlib.sha256(raw).hexdigest(),file=str((OUT/'sources'/name.lower()).relative_to(ROOT))))
    finally:fs.close()
    emit('source-images.json',dict(rows=rows,source=str(LATEST/'disk-cas-lab.img'),source_sha256=sha(LATEST/'disk-cas-lab.img'),copy_only=True))

if __name__=='__main__':extract()
