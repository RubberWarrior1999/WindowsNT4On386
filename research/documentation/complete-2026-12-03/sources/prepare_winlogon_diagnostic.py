"""Offline, disposable v9 disk with exact Winlogon API result probes.

No live injection. Preferred-base executable only; the diagnostic section
records API results without changing flags or non-result registers. The
normal Setup reboot call is held in a user-mode loop for read-only capture.
"""
from pathlib import Path
import sys,struct,hashlib,json,shutil
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
VM=ROOT/'vm/original-386';src=VM/'disk-386-v8.img';dst=VM/'disk-386-v9-diag.img'
cfg=VM/'86box.cfg';backup=VM/'86box.cfg.before-v9-diag'
assert not dst.exists() and not backup.exists()
f=FAT16(src);original=f.content('/WINNT/SYSTEM32/WINLOGON.EXE');f.close()
p=pefile.PE(data=original);assert p.OPTIONAL_HEADER.ImageBase==0x1000000
data=bytearray(original)
base=0x1000000;rva=p.OPTIONAL_HEADER.SizeOfImage
alignment=p.OPTIONAL_HEADER.FileAlignment
last=p.sections[-1];assert last.Name.rstrip(b'\0')==b'.reloc'
raw=last.PointerToRawData+rva-last.VirtualAddress
assert raw>=len(data) and raw%alignment==0
data+=bytes(raw-len(data))
table=base+rva+0x100;code=bytearray();patches=[]
for index,(site,iat) in enumerate([(0x68fb,0x1e074),(0x6923,0x1e078),(0x73e7,0x1e218)]):
 off=p.get_offset_from_rva(site);expected=b'\xff\x15'+struct.pack('<I',base+iat)
 assert data[off:off+6]==expected
 dest=rva+len(code)
 # Original call's arguments remain on the same stack. MOV/PUSH/POP preserve
 # the returned EFLAGS. Save EDX before reading LastError or caller locals.
 code+=expected+b'\xa3'+struct.pack('<I',table+index*16)
 code+=b'\x52\x64\x8b\x15\x34\x00\x00\x00\x89\x15'+struct.pack('<I',table+index*16+4)
 if index==1:
  code+=b'\x8b\x55\xe8\x89\x15'+struct.pack('<I',table+index*16+8)
  code+=b'\x8b\x95'+struct.pack('<i',-0x87c)+b'\x89\x15'+struct.pack('<I',table+index*16+12)
 code+=b'\x5a\xe9'+struct.pack('<i',site+6-(rva+len(code)+6))
 data[off:off+6]=b'\xe9'+struct.pack('<i',dest-(site+5))+b'\x90'
 patches.append(dict(site=hex(base+site),original=expected.hex(),probe=hex(base+dest)))
assert len(code)<0x100
rawsize=(512+alignment-1)//alignment*alignment
section=bytearray(rawsize);section[:len(code)]=code
section[0x100:0x130]=b'\xfe'*48
section[0x140:0x148]=b'CSRDIAG9'
# Retain all original RVAs and original relocation directory.
# Header slack contains the executable's bound import table. Keep it intact;
# retain and extend the last section instead. Relocation directory bytes/RVAs
# remain unchanged, and the original overlay also remains before the probe.
sec_at=last.get_file_offset()
data[sec_at:sec_at+8]=b'.r386dbg'
struct.pack_into('<I',data,sec_at+8,rva-last.VirtualAddress+0x200)
struct.pack_into('<I',data,sec_at+16,raw+rawsize-last.PointerToRawData)
struct.pack_into('<I',data,sec_at+36,0xe0000020)
struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfImage'),rva+0x1000)
struct.pack_into('<I',data,p.OPTIONAL_HEADER.get_field_absolute_offset('SizeOfCode'),p.OPTIONAL_HEADER.SizeOfCode+rawsize)
off=p.get_offset_from_rva(0x9409);assert data[off:off+6]==bytes.fromhex('ff15b4e50101')
data[off:off+6]=bytes.fromhex('ebfe90909090')
data+=section;q=pefile.PE(data=data)
struct.pack_into('<I',data,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum())
assert pefile.PE(data=data).verify_checksum()
kernel=(ROOT/'kernel-386-v9/ntoskrnl.exe').read_bytes()
shutil.copyfile(src,dst)
ranges=[]
for path,payload in [('/WINNT/SYSTEM32/NTOSKRNL.EXE',kernel),('/WINNT/SYSTEM32/WINLOGON.EXE',bytes(data))]:
 fs=FAT16(dst);e=fs.files[path];clusters=fs.clusters(e['cluster']);size=fs.spc*fs.bps
 assert len(payload)<=len(clusters)*size,'Diagnostic requires new clusters; do not improvise'
 padded=payload.ljust(len(clusters)*size,b'\0')
 with dst.open('r+b') as out:
  for i,c in enumerate(clusters):
   at=fs.dataat+(c-2)*size;out.seek(at);out.write(padded[i*size:(i+1)*size]);ranges.append((at,at+size))
  at=e['dir_offset']+28;out.seek(at);out.write(struct.pack('<I',len(payload)));ranges.append((at,at+4))
 fs.close();check=FAT16(dst);assert check.content(path)==payload;check.close()
pos=0
with src.open('rb') as a,dst.open('rb') as b:
 for start,end in sorted(ranges)+[(src.stat().st_size,src.stat().st_size)]:
  assert start>=pos;a.seek(pos);b.seek(pos);left=start-pos
  while left:
   n=min(left,1<<20);assert a.read(n)==b.read(n);left-=n
  pos=end
old=cfg.read_text();assert old.count('hdd_02_fn = disk-386-v9.img')==1
backup.write_text(old);cfg.write_text(old.replace('hdd_02_fn = disk-386-v9.img','hdd_02_fn = disk-386-v9-diag.img'))
report=dict(source=str(src),diagnostic_disk=str(dst),probe_table=hex(table),
 patches=patches,held_reboot_site='0x1009409',winlogon_sha256=hashlib.sha256(data).hexdigest(),
 all_unrelated_bytes_preserved=True,preferred_base_only=True)
(ROOT/'reports/winlogon-diagnostic-prepared.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
