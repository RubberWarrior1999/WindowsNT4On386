from pathlib import Path
import sys,shutil,json,hashlib,subprocess,io
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib,pefile
iso=ROOT.parent/'WinNT4EN_SP6.NT4ALIVE.iso'
assert hashlib.file_digest(iso.open('rb'),'sha256').hexdigest()=='e2717fd1182c7a00c32001ebb0f769b49fdf66a72a2b3984c2198ad4de719a2a'
vm=ROOT/'vm/original-386';vm.mkdir(parents=True,exist_ok=True)
app=ROOT/'emulator';app.mkdir(exist_ok=True)
source=ROOT.parent/'server2003-sp2-audit/emulator/86Box70-b10294/app'
for p in source.iterdir():
 if p.is_file() and p.suffix.lower() in ['.exe','.dll']:shutil.copy2(p,app/p.name)
subprocess.run([sys.executable,str(ROOT.parent/'xp486-cpuid/make_cd_boot_disk.py'),str(vm/'boot-cd-classic.img')],check=True)
disk=vm/'disk.img'
if not disk.exists():
 with disk.open('wb') as f:f.truncate(512*63*16*1024)
cfg='''[General]
confirm_exit = 0
sound_gain = -100
vid_renderer = qt_software

[Machine]
cpu_family = am386dx
cpu_multi = 1
cpu_speed = 40000000
cpu_use_dynarec = 0
fpu_type = 387
machine = asus386
mem_size = 32768
time_sync = disabled

[Video]
gfxcard = et4000ax

[Input devices]
keyboard_type = keyboard_at
mouse_type = serial

[Hard disks]
hdd_01_fn = boot-cd-classic.img
hdd_01_ide_channel = 0:0
hdd_01_parameters = 17, 4, 306, 0, ide
hdd_01_speed = ramdisk
hdd_02_fn = disk.img
hdd_02_ide_channel = 0:1
hdd_02_parameters = 63, 16, 1024, 0, ide
hdd_02_speed = ramdisk

[Floppy and CD-ROM drives]
cdrom_01_ide_channel = 1:0
cdrom_01_image_path = {iso}
cdrom_01_parameters = 0, atapi
cdrom_01_speed = 24
fdd_01_type = 35_2hd
fdd_02_type = none

[Storage controllers]
hdc_1 = ide_isa_2ch
'''.format(iso=iso.as_posix())
(vm/'86box.cfg').write_text(cfg)
original=ROOT/'nt4alive-original';original.mkdir(exist_ok=True)
c=pycdlib.PyCdlib();c.open(str(iso));manifest=[]
names=next(fs for path,ds,fs in c.walk(iso_path='/I386') if path=='/I386')
for n in ['NTOSKRNL.EXE','NTKRNLMP.EXE','NTDLL.DLL','KERNEL32.DLL','HAL.DLL','SETUPLDR.BIN','NTLDR','NTDETECT.COM','SETUPDD.SYS','TXTSETUP.SIF','WIN32K.SYS']:
 p=original/n.lower();source_name=n if n in names else n[:-1]+'_'
 if source_name==n:c.get_file_from_iso(local_path=str(p),iso_path='/I386/'+n)
 else:
  raw=original/source_name;c.get_file_from_iso(local_path=str(raw),iso_path='/I386/'+source_name)
  subprocess.run(['expand.exe',str(raw),str(p)],check=True,capture_output=True)
 manifest.append({'path':'/I386/'+source_name,'sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'size':p.stat().st_size})
c.close()
(ROOT/'reports/nt4alive-core-manifest.json').write_text(json.dumps(manifest,indent=2))
print('Prepared',vm)
print('Emulator',app/'86Box.exe')
