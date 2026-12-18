"""Inventory explicitly scoped obsolete NT4 media; does not delete files."""
from pathlib import Path
import hashlib,json,datetime
ROOT=Path(__file__).resolve().parent.parent;OUT=ROOT/'documentation/complete-2026-12-03';REC=ROOT/'documentation/recovery'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 OUT.mkdir(exist_ok=True);r=json.loads((REC/'verification.json').read_text());assert r['passed'] and r['retained_ISO_not_required']
 manifest=json.loads((REC/'manifest.json').read_text());items=[]
 def add(path,action,kind,reason):
  path=path.resolve();assert path.is_relative_to(ROOT.parent.resolve()) and path.is_file() and not path.is_symlink()
  row=dict(path=str(path),action=action,kind=kind,reason=reason,bytes=path.stat().st_size,sha256=sha(path));items.append(row);print(action,kind,path.name,flush=True)
 protected={
  (ROOT/'vm/original-386/disk-386-v20.img').resolve():'Definitive installed reference selected by original-386/86box.cfg',
  (ROOT/'vm/arith-v23-maxperf30-r2-386/disk-cas-lab.img').resolve():'Latest experimental 386 R2 clone',
  (ROOT/'vm/arith-v23-maxperf30-r2-486/disk-cas-lab.img').resolve():'Latest experimental 486 R2 clone'}
 latest=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso';add(latest,'preserve','ISO','Newest existing NT4 ISO, strict experimental v25')
 for key in ['v12','v21','v22']:
  path=Path(manifest['targets'][key]['original_path']);assert sha(path)==manifest['targets'][key]['sha256'];add(path,'delete','obsolete ISO','Exact offline restoration independently verified')
  sidecar=path.with_suffix('.iso.sha256')
  if sidecar.exists():add(sidecar,'delete','obsolete ISO checksum','SHA-256 preserved in recovery manifest and documentation')
 for path in sorted((ROOT/'vm').rglob('*.img')):
  if path.stat().st_size<67108864:continue
  if path.resolve() in protected:add(path,'preserve','VM disk',protected[path.resolve()])
  else:add(path,'delete','obsolete VM disk','Older NT4 test clone/snapshot; payloads, configs and reports retained')
 assert all(str(p) in {r['path'] for r in items if r['action']=='preserve'} for p in protected)
 for entry in r['restorations']:
  p=Path(entry['output']);assert p.resolve().is_relative_to((ROOT/'documentation/recovery-verification').resolve()) and sha(p)==entry['sha256'];add(p,'delete','verification temporary','Temporary round-trip output; compressed verified package retained')
 for p in REC.iterdir():
  if p.is_file():add(p,'preserve','recovery','Required independent regeneration package')
 old=sum(r['bytes'] for r in items if r['action']=='delete' and r['kind']!='verification temporary');temp=sum(r['bytes'] for r in items if r['action']=='delete' and r['kind']=='verification temporary')
 data=dict(scope='NT4 project only; no Windows XP/2000/98/Me/Server/other ISO touched',authorized_by='User request to remove old ISOs and test disks after documenting regeneration',items=items,old_artifacts_bytes=old,temporary_verification_bytes=temp,recovery_package_bytes=r['package_bytes'],expected_net_old_media_saving_bytes=old-r['package_bytes'],recursive_delete=False,executed=False)
 (OUT/'cleanup-plan.json').write_text(json.dumps(data,indent=2)+'\n');print('Scoped cleanup plan written',sum(x['action']=='delete' for x in items),'files',old,'old-artifact bytes',flush=True)
if __name__=='__main__':main()
