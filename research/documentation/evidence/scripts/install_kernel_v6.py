"""Apply tested v6 UP kernel to a separate copy of the offline installed FAT16 disk."""
from pathlib import Path
import struct,hashlib,json,shutil
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent;VM=ROOT/'vm/original-386'
source=VM/'disk-386-v5.img';target=VM/'disk-386-v6.img'
cfg=VM/'86box.cfg';backup=VM/'86box.cfg.before-kernel-v6'
tests=json.loads((ROOT/'reports/kernel-386-v6-tests.json').read_text())
assert len(tests)==2 and all(x['passed'] for x in tests)
function_tests=json.loads((ROOT/'reports/kernel-386-v6-interlocked-tests.json').read_text())
assert len(function_tests)==2 and all(x['passed'] for x in function_tests)
assert not target.exists() and not backup.exists()
m=json.loads((ROOT/'kernel-386-v6/ntoskrnl.exe.manifest.json').read_text())
payload=(ROOT/'kernel-386-v6/ntoskrnl.exe').read_bytes()
assert hashlib.sha256(payload).hexdigest()==m['output_sha256']
previous=json.loads((ROOT/'kernel-386-v5/ntoskrnl.exe.manifest.json').read_text())
fs=FAT16(source);entry=fs.files['/WINNT/SYSTEM32/NTOSKRNL.EXE']
old=fs.content('/WINNT/SYSTEM32/NTOSKRNL.EXE')
assert hashlib.sha256(old).hexdigest()==previous['output_sha256']
clusters=fs.clusters(entry['cluster']);clbytes=fs.spc*fs.bps
assert len(payload)<=len(clusters)*clbytes,'New kernel exceeds original allocated clusters'
owned=set(clusters)
for name,e in fs.files.items():
 if name!='/WINNT/SYSTEM32/NTOSKRNL.EXE':assert not owned.intersection(fs.clusters(e['cluster']))
original_cfg=cfg.read_text()
assert original_cfg.count('hdd_02_fn = disk-386-v5.img')==1
oldcd='cdrom_01_image_path = C:/Users/user/Downloads/Windows NT 4.0 - 386 kernel v5 experimental.iso'
newcd=oldcd.replace('v5','v6')
assert oldcd in original_cfg and (ROOT.parent/'Windows NT 4.0 - 386 kernel v6 experimental.iso').exists()
with source.open('rb') as f:source_sha=hashlib.file_digest(f,'sha256').hexdigest()
shutil.copyfile(source,target)
ranges=[];padded=payload.ljust(len(clusters)*clbytes,b'\0')
with target.open('r+b') as f:
 for i,c in enumerate(clusters):
  at=fs.dataat+(c-2)*clbytes;f.seek(at);f.write(padded[i*clbytes:(i+1)*clbytes]);ranges.append((at,at+clbytes))
 f.seek(entry['dir_offset']+28);f.write(struct.pack('<I',len(payload)))
 ranges.append((entry['dir_offset']+28,entry['dir_offset']+32))
oldfat=fs.fat;fs.close()
check=FAT16(target)
assert check.content('/WINNT/SYSTEM32/NTOSKRNL.EXE')==payload
assert check.fat==oldfat
check.close()
# Verify each disk byte outside the explicitly owned file allocation and
# its directory size field is unchanged. Also verify the original remains.
ranges.sort();position=0
with source.open('rb') as a,target.open('rb') as b:
 for start,end in ranges+[(source.stat().st_size,source.stat().st_size)]:
  if start<position:continue
  a.seek(position);b.seek(position);left=start-position
  while left:
   n=min(left,1<<20);assert a.read(n)==b.read(n);left-=n
  position=end
with source.open('rb') as f:assert hashlib.file_digest(f,'sha256').hexdigest()==source_sha
backup.write_text(original_cfg)
cfg.write_text(original_cfg.replace('hdd_02_fn = disk-386-v5.img','hdd_02_fn = disk-386-v6.img').replace(oldcd,newcd))
with target.open('rb') as f:target_sha=hashlib.file_digest(f,'sha256').hexdigest()
report={'source_disk':str(source),'source_sha256':source_sha,'new_disk':str(target),'new_disk_sha256':target_sha,'configuration_backup':str(backup),'old_kernel_sha256':previous['output_sha256'],'new_kernel_sha256':m['output_sha256'],'old_kernel_bytes':len(old),'new_kernel_bytes':len(payload),'fat_unchanged':True,'original_disk_preserved':True,'only_kernel_content_and_size_changed':True,'tests':tests}
(ROOT/'reports/kernel-v6-installed.json').write_text(json.dumps(report,indent=2));print(json.dumps(report,indent=2))

