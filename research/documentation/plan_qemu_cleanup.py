"""Scope runtime QEMU artifacts for NT4; preserve historical reports/sources."""
from pathlib import Path
import json,hashlib
ROOT=Path(__file__).resolve().parent.parent;OUT=ROOT/'documentation/complete-2026-12-03'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 selected={};reportdirs=set();vmfolders=[]
 def add(p,reason):
  p=p.resolve();assert p.is_relative_to(ROOT.resolve()) and p.is_file() and not p.is_symlink()
  selected[str(p)]=dict(path=str(p),bytes=p.stat().st_size,sha256=sha(p),reason=reason)
 for p in (ROOT/'reports').glob('*/result.json'):
  try:d=json.loads(p.read_text())
  except (ValueError,UnicodeError):continue
  if str(d.get('engine','')).startswith('QEMU'):reportdirs.add(p.parent)
 for p in (ROOT/'reports').glob('qemu-*'):
  if p.is_dir():reportdirs.add(p)
 suffixes={'.bin','.img','.raw','.dmp','.qcow2','.vhd','.vmdk','.png','.bmp','.ppm','.pbm','.log'}
 for folder in sorted(reportdirs):
  for p in folder.rglob('*'):
   if p.is_file() and p.suffix.lower() in suffixes:add(p,'Runtime QEMU memory/screenshot/image/trace; result summaries retained')
 for p in [ROOT/'reports/atomic-folds-study/ring3-neg-test.img',ROOT/'reports/atomic-folds-study/qemu-neg-data.bin']:
  if p.exists():add(p,'Dedicated QEMU LOCK NEG test runtime artifact')
 for folder in sorted((ROOT/'vm').iterdir()):
  if not folder.is_dir() or not (folder.name.endswith('486') or '-native486' in folder.name):continue
  assert folder.name!='original-386';vmfolders.append(str(folder.resolve()))
  for p in folder.rglob('*'):
   if p.is_file():add(p,'Dedicated native-486 QEMU test clone/residual configuration')
 protected=[ROOT/'vm/original-386/disk-386-v20.img',ROOT/'vm/arith-v23-maxperf30-r2-386/disk-cas-lab.img',ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso']
 assert not set(selected)&{str(p.resolve()) for p in protected}
 data=dict(scope='Runtime QEMU resources of NT4 only; installed shared emulator and other projects excluded',files=list(selected.values()),VM_folders=vmfolders,QEMU_report_folders=[str(p.relative_to(ROOT)) for p in sorted(reportdirs)],total_bytes=sum(x['bytes'] for x in selected.values()),protected=[dict(path=str(p.resolve()),sha256=sha(p)) for p in protected],historical_JSON_reports_and_source_scripts_retained=True)
 (OUT/'qemu-cleanup-plan.json').write_text(json.dumps(data,indent=2)+'\n');print('QEMU runtime cleanup plan',len(selected),'files',data['total_bytes'],'bytes',len(vmfolders),'clone directories',flush=True)
if __name__=='__main__':main()
