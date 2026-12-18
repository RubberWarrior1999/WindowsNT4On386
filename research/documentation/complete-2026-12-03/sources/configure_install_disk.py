"""Enable the already attached blank IDE slave in the AMI CMOS, offline.

Only the second-drive type/geometry and the standard CMOS checksum are changed.
The hard disk images and bootloader are not modified.
"""
from pathlib import Path
import hashlib,json,struct
ROOT=Path(__file__).resolve().parent
vm=ROOT/'vm/original-386';nv=vm/'nvr/asus386.nvr'
b=bytearray(nv.read_bytes());before=bytes(b)
assert len(b)==128
assert b[0x12]>>4==1 and b[0x12]&15==0
assert int.from_bytes(b[0x2e:0x30],'big')==sum(b[0x10:0x2e])&0xffff
cfg=(vm/'86box.cfg').read_text()
assert 'hdd_02_parameters = 63, 16, 1024, 0, ide' in cfg
assert 'hdd_02_ide_channel = 0:1' in cfg
disk=vm/'disk.img';assert disk.stat().st_size==1024*16*63*512
with disk.open('rb') as f:assert f.read(512)==bytes(512)
backup=nv.with_name('asus386.nvr.before-enable-disk-d')
assert not backup.exists();backup.write_bytes(before)
b[0x12]=(b[0x12]&0xf0)|0xf
b[0x1a]=47
struct.pack_into('<H',b,0x24,1024)
b[0x26]=16
struct.pack_into('<H',b,0x27,0xffff) # No write precompensation.
b[0x29]=8 # Standard drive-parameter flag for more than eight heads.
struct.pack_into('<H',b,0x2a,1023)
b[0x2c]=63
b[0x2e:0x30]=(sum(b[0x10:0x2e])&0xffff).to_bytes(2,'big')
changed=[i for i,(x,y) in enumerate(zip(before,b)) if x!=y]
assert set(changed)<=({0x12,0x1a,0x2e,0x2f}|set(range(0x24,0x2d)))
nv.write_bytes(b);assert nv.read_bytes()==b
result={'file':str(nv),'backup':str(backup),'before_sha256':hashlib.sha256(before).hexdigest(),
 'after_sha256':hashlib.sha256(b).hexdigest(),'changed_offsets':[hex(i) for i in changed],
 'drive_d':{'type':47,'cylinders':1024,'heads':16,'sectors':63,'bytes':disk.stat().st_size},
 'checksum_valid':int.from_bytes(b[0x2e:0x30],'big')==sum(b[0x10:0x2e])&0xffff,
 'disk_images_modified':False}
(ROOT/'reports/install-disk-cmos.json').write_text(json.dumps(result,indent=2))
print(json.dumps(result,indent=2))
