"""Preserve v4 CPU patches; correct only OLEACCRC.DLL's PE checksum."""
from pathlib import Path
import sys,io,struct,hashlib,json,shutil
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib,pefile
SRC=ROOT.parent/'Windows NT 4.0 - 386 kernel v4 experimental.iso'
DST=ROOT.parent/'Windows NT 4.0 - 386 kernel v4b experimental.iso'
payload=(ROOT/'reports/oleacc-copy/oleaccrc-fixed-dll.cab').read_bytes()
original=(ROOT/'reports/oleacc-copy/oleaccrc.dl_').read_bytes()
fixed=(ROOT/'reports/oleacc-copy/fixed/oleaccrc.dll').read_bytes()
pe=pefile.PE(data=fixed);assert pe.OPTIONAL_HEADER.CheckSum==pe.generate_checksum()
off=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
assert fixed[:off]==original[:off] and fixed[off+4:]==original[off+4:]
assert payload[:4]==b'MSCF' and payload[struct.unpack_from('<I',payload,16)[0]+16:].startswith(b'oleaccrc.dll\0')
assert not DST.exists(),'Refuse overwrite'
assert hashlib.file_digest(SRC.open('rb'),'sha256').hexdigest()=='47175f52e7ef1943718922e16149dfa857c20b2498717e69da06ea8b52929593'
c=pycdlib.PyCdlib();c.open(str(SRC));records=[]
for key in ['iso_path','joliet_path']:
 path='/I386/OLEACCRC.DL_' if key=='iso_path' else '/I386/oleaccrc.dl_'
 rec=c.get_record(**{key:path})
 s=io.BytesIO();c.get_file_from_iso_fp(s,**{key:path})
 assert s.getvalue()==(ROOT/'reports/oleaccrc.dl_').read_bytes()
 with SRC.open('rb') as f:f.seek(rec.parent.extent_location()*2048);data=f.read(rec.parent.data_length)
 at=0;matches=[]
 while at<len(data):
  n=data[at]
  if not n:at=(at//2048+1)*2048;continue
  if data[at+33:at+33+data[at+32]]==rec.file_identifier():matches.append(rec.parent.extent_location()*2048+at)
  at+=n
 assert len(matches)==1;records.append(matches[0])
c.close();shutil.copyfile(SRC,DST)
with DST.open('r+b') as f:
 f.seek(0,2);extent=f.tell()//2048;f.write(payload);f.write(bytes((-len(payload))%2048))
 for at in records:
  f.seek(at+2);f.write(struct.pack('<I',extent)+struct.pack('>I',extent))
  f.seek(at+10);f.write(struct.pack('<I',len(payload))+struct.pack('>I',len(payload)))
 f.seek(0,2);volume=f.tell()//2048
 for sector in range(16,40):
  f.seek(sector*2048);d=f.read(2048);assert d[1:6]==b'CD001'
  if d[0]==255:break
  if d[0] in [1,2]:f.seek(sector*2048+80);f.write(struct.pack('<I',volume)+struct.pack('>I',volume))
c=pycdlib.PyCdlib();c.open(str(DST));old=pycdlib.PyCdlib();old.open(str(SRC))
for key in ['iso_path','joliet_path']:
 path='/I386/OLEACCRC.DL_' if key=='iso_path' else '/I386/oleaccrc.dl_'
 s=io.BytesIO();c.get_file_from_iso_fp(s,**{key:path});assert s.getvalue()==payload
for p in ['/I386/NTOSKRNL.EXE','/I386/NTKRNLMP.EXE','/I386/SETUPLDR.BIN']:
 a=io.BytesIO();b=io.BytesIO();old.get_file_from_iso_fp(a,iso_path=p);c.get_file_from_iso_fp(b,iso_path=p);assert a.getvalue()==b.getvalue()
assert old.eltorito_boot_catalog.initial_entry.load_rba==c.eltorito_boot_catalog.initial_entry.load_rba
c.close();old.close()
report={'source':str(SRC),'output':str(DST),'output_sha256':hashlib.file_digest(DST.open('rb'),'sha256').hexdigest(),'file':'OLEACCRC.DLL','original_checksum':'0x108e3','correct_checksum':'0x42c20','only_pe_checksum_changed':True,'cpu_patches_preserved':True,'iso_joliet_verified':True,'disk_source_identical':True}
(ROOT/'reports/oleaccrc-iso-fix.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
