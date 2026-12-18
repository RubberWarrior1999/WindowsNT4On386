"""Install v11 into an offline clone; allocate only verified free FAT16 clusters."""
from pathlib import Path
import struct,hashlib,json,shutil,math
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent;VM=ROOT/'vm/original-386'
source=VM/'disk-386-v8.img';target=VM/'disk-386-v11.img'
cfg=VM/'86box.cfg';backup=VM/'86box.cfg.before-kernel-v11'
def digest(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
tests=json.loads((ROOT/'reports/kernel-386-v11-tests.json').read_text())
functions=json.loads((ROOT/'reports/kernel-386-v11-interlocked-tests.json').read_text())
cow=json.loads((ROOT/'reports/kernel-386-v11-cow-tests.json').read_text())
assert len(tests)==len(functions)==len(cow)==2 and all(x['passed'] for x in tests+functions+cow)
assert not target.exists() and not backup.exists()
path='/WINNT/SYSTEM32/NTOSKRNL.EXE'
m=json.loads((ROOT/'kernel-386-v11/ntoskrnl.exe.manifest.json').read_text())
previous=json.loads((ROOT/'kernel-386-v8/ntoskrnl.exe.manifest.json').read_text())
payload=(ROOT/'kernel-386-v11/ntoskrnl.exe').read_bytes()
assert hashlib.sha256(payload).hexdigest()==m['output_sha256']
fs=FAT16(source);entry=fs.files[path];old=fs.content(path)
assert hashlib.sha256(old).hexdigest()==previous['output_sha256']
clusters=fs.clusters(entry['cluster']);original_clusters=list(clusters);clbytes=fs.spc*fs.bps
owned=set(clusters)
for name,e in fs.files.items():
 if name!=path:assert not owned.intersection(fs.clusters(e['cluster']))
bpb=fs.read(fs.base,512);sectors=struct.unpack_from('<H',bpb,19)[0] or struct.unpack_from('<I',bpb,32)[0]
max_cluster=(fs.base+sectors*512-fs.dataat)//clbytes+1
needed=max(0,math.ceil(len(payload)/clbytes)-len(clusters))
free=[c for c in range(2,min(max_cluster+1,len(fs.fat)//2)) if struct.unpack_from('<H',fs.fat,2*c)[0]==0]
assert len(free)>=needed
extra=free[:needed];clusters+=extra;newfat=bytearray(fs.fat)
fat_entries=[]
if extra:
 for a,b in zip([original_clusters[-1]]+extra,extra+[0xffff]):
  struct.pack_into('<H',newfat,2*a,b);fat_entries.append(a)
assert len(payload)<=len(clusters)*clbytes
original_cfg=cfg.read_text()
assert original_cfg.count('hdd_02_fn = disk-386-v10.img')==1
oldcd='cdrom_01_image_path = C:/Users/user/Downloads/Windows NT 4.0 - 386 kernel v10 experimental.iso'
newcd=oldcd.replace('v10','v11')
assert oldcd in original_cfg and (ROOT.parent/'Windows NT 4.0 - 386 kernel v11 experimental.iso').exists()
for i in range(fs.nf):
 assert fs.read(fs.base+(fs.res+i*fs.spf)*fs.bps,len(fs.fat))==fs.fat
source_sha=digest(source);shutil.copyfile(source,target)
ranges=[];padded=payload.ljust(len(clusters)*clbytes,b'\0')
with target.open('r+b') as f:
 for i,c in enumerate(clusters):
  at=fs.dataat+(c-2)*clbytes;f.seek(at);f.write(padded[i*clbytes:(i+1)*clbytes]);ranges.append((at,at+clbytes))
 for copy in range(fs.nf):
  fatat=fs.base+(fs.res+copy*fs.spf)*fs.bps
  for c in fat_entries:
   at=fatat+c*2;f.seek(at);f.write(newfat[c*2:c*2+2]);ranges.append((at,at+2))
 at=entry['dir_offset']+28;f.seek(at);f.write(struct.pack('<I',len(payload)));ranges.append((at,at+4))
fs.close();check=FAT16(target)
assert check.content(path)==payload and check.clusters(entry['cluster'])==clusters and check.fat==newfat
for i in range(check.nf):
 assert check.read(check.base+(check.res+i*check.spf)*check.bps,len(newfat))==newfat
check.close()
# Compare every byte not in the explicitly owned allocation, size field,
# or the two FAT copies' old tail and new free-cluster entries.
position=0
with source.open('rb') as a,target.open('rb') as b:
 for start,end in sorted(ranges)+[(source.stat().st_size,source.stat().st_size)]:
  assert start>=position
  a.seek(position);b.seek(position);left=start-position
  while left:
   n=min(left,1<<20);assert a.read(n)==b.read(n);left-=n
  position=end
assert digest(source)==source_sha
backup.write_text(original_cfg)
cfg.write_text(original_cfg.replace('hdd_02_fn = disk-386-v10.img','hdd_02_fn = disk-386-v11.img').replace(oldcd,newcd))
report={'source_disk':str(source),'source_sha256':source_sha,'new_disk':str(target),
 'new_disk_sha256':digest(target),'configuration_backup':str(backup),
 'old_kernel_sha256':previous['output_sha256'],'new_kernel_sha256':m['output_sha256'],
 'old_kernel_bytes':len(old),'new_kernel_bytes':len(payload),'additional_free_clusters':extra,
 'fat_copies_verified':True,'all_other_disk_bytes_unchanged':True,'source_preserved':True,
 'semantic_tests':tests,'function_tests':functions}
(ROOT/'reports/kernel-v11-installed.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))
