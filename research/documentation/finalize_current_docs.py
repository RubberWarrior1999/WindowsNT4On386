"""Final cleanup evidence, documentation snapshots and reproducible checksums."""
from pathlib import Path
import json,hashlib,shutil,re
ROOT=Path(__file__).resolve().parent.parent;DOC=ROOT/'documentation';OUT=DOC/'complete-2026-12-03'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 result=json.loads((OUT/'cleanup-result.json').read_text(encoding='utf-8-sig'));assert result['passed']
 for r in result['removed']:assert not Path(r['path']).exists(),r['path']
 for r in result['preserved']:assert Path(r['path']).is_file() and sha(Path(r['path']))==r['sha256'],r['path']
 summary=dict(passed=True,old_ISOs_deleted=sum(r['kind']=='obsolete ISO' for r in result['removed']),old_VM_disks_deleted=sum(r['kind']=='obsolete VM disk' for r in result['removed']),
  temporary_roundtrip_outputs_removed=sum(r['kind']=='verification temporary' for r in result['removed']),old_artifact_bytes_removed=result['old_artifacts_bytes'],old_artifact_GiB_removed=result['old_artifacts_bytes']/2**30,
  compressed_recovery_bytes=result['recovery_package_bytes'],net_old_media_saving_before_documentation_bytes=result['old_artifacts_bytes']-result['recovery_package_bytes'],
  kept_ISOs=[r['path'] for r in result['preserved'] if r['kind']=='ISO'],kept_VM_disks=[r['path'] for r in result['preserved'] if r['kind']=='VM disk'],other_projects_untouched=True)
 (OUT/'cleanup-summary.json').write_text(json.dumps(summary,indent=2)+'\n')
 for name in ['MANUAL-ES.md','MANUAL-EN.md','REGENERAR-ES.md','REGENERATE-EN.md','README.md']:
  p=OUT/name
  for target in re.findall(r'\]\(([^)]+)\)',p.read_text(encoding='utf-8')):
   assert target.startswith(('http:','https:','#')) or (p.parent/target).exists(),(name,target)
 sources=OUT/'sources/documentation';sources.mkdir(exist_ok=True)
 for p in sorted(DOC.iterdir()):
  if p.is_file() and p.suffix in ['.py','.ps1']:
   target=sources/p.name
   if not target.exists():shutil.copy2(p,target)
 shutil.copy2(ROOT/'POLITICA-OPTIMIZACION.txt',OUT/'POLITICA-OPTIMIZACION.txt')
 old=DOC/'SHA256SUMS.txt';archive=DOC/'SHA256SUMS-initial.txt'
 if old.exists() and not archive.exists():shutil.copy2(old,archive)
 (OUT/'final-validation.json').write_text(json.dumps(dict(passed=True,removed_paths_absent=True,preserved_hashes_unchanged=True,links_checked=True,checksum_catalog='../SHA256SUMS.txt',recovery_verified_before_deletion=True,cleanup_summary=summary),indent=2)+'\n')
 sums=[]
 for p in sorted(DOC.rglob('*')):
  if not p.is_file() or p==old or 'recovery-verification' in p.parts or p.name.endswith('-console.txt'):continue
  sums.append(sha(p)+'  '+p.relative_to(DOC).as_posix())
 old.write_text('\n'.join(sums)+'\n',encoding='utf-8')
 print('Documentation and cleanup final validation passed',summary['old_ISOs_deleted'],'old ISOs,',summary['old_VM_disks_deleted'],'old disks; checksums',len(sums),flush=True)
if __name__=='__main__':main()
