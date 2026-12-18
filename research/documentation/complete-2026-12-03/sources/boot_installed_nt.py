"""Switch the offline auxiliary GRUB disk to installed NT, preserving a CD option."""
from pathlib import Path
import hashlib,struct,json
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent
path=ROOT/'vm/original-386/boot-cd-classic.img'
backup=path.with_name('boot-cd-classic.before-installed-nt.img')
menu=b'''timeout 2
default 0
title Windows NT 4 - installed system
root (hd0,0)
chainloader +1
boot

title Windows NT 4 - CD installer
cdrom --init
map --hook
root (cd0)
chainloader (cd0)
boot
'''
assert not backup.exists(),'Refusing to overwrite boot backup'
fs=FAT16(path)
oldmenu=fs.content('/MENU.LST')
assert hashlib.sha256(oldmenu).hexdigest()=='23ea3293a33baea7d7e03d19e73695cb8833d3005b9cec645809c993224a41dc'
assert b'NTLDR' in fs.read(fs.base,512), 'Expected NT partition boot sector'
assert b'rdisk(1)partition(1)\\WINNT' in fs.content('/BOOT.INI')
protected={p:hashlib.sha256(fs.content(p)).hexdigest() for p in ['/GRLDR','/NTLDR','/NTDETECT.COM','/BOOT.INI','/BOOTSECT.DOS']}
e=fs.files['/MENU.LST'];clusters=fs.clusters(e['cluster']);clusterbytes=fs.spc*fs.bps
assert len(menu)<=len(clusters)*clusterbytes
original=path.read_bytes();patched=bytearray(original);allowed=set(range(e['dir_offset']+28,e['dir_offset']+32))
content=menu.ljust(len(clusters)*clusterbytes,b'\0')
for i,c in enumerate(clusters):
 at=fs.dataat+(c-2)*clusterbytes
 patched[at:at+clusterbytes]=content[i*clusterbytes:(i+1)*clusterbytes]
 allowed.update(range(at,at+clusterbytes))
struct.pack_into('<I',patched,e['dir_offset']+28,len(menu));fs.close()
changed=[i for i,(a,b) in enumerate(zip(original,patched)) if a!=b]
assert set(changed)<=allowed and patched[:512]==original[:512]
backup.write_bytes(original);path.write_bytes(patched)
check=FAT16(path);assert check.content('/MENU.LST')==menu
for p,sha in protected.items():assert hashlib.sha256(check.content(p)).hexdigest()==sha
check.close()
report={'disk':str(path),'backup':str(backup),'before_sha256':hashlib.sha256(original).hexdigest(),'after_sha256':hashlib.sha256(patched).hexdigest(),'changed_bytes':len(changed),'new_menu':menu.decode(),'boot_sector_preserved':True,'other_files_preserved':protected,'installation_disk_modified':False,'vm_was_offline':True}
(ROOT/'reports/installed-nt-boot-fix.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
