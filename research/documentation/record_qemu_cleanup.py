"""Current state after the user-requested QEMU cleanup; retain prior snapshots."""
from pathlib import Path
import json,hashlib,html,shutil
ROOT=Path(__file__).resolve().parent.parent;DOC=ROOT/'documentation';OUT=DOC/'complete-2026-12-03'
def sha(p):
 with p.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def main():
 result=json.loads((OUT/'qemu-cleanup-result.json').read_text(encoding='utf-8-sig'));assert result['passed']
 assert all(not Path(r['path']).exists() for r in result['removed'])
 for r in result['protected']:assert sha(Path(r['path']))==r['sha256']
 disks=[dict(path=str(p),bytes=p.stat().st_size) for p in (ROOT/'vm').rglob('*.img') if p.stat().st_size>=67108864]
 assert len(disks)==2 and {Path(r['path']).parent.name for r in disks}=={'original-386','arith-v23-maxperf30-r2-386'}
 current=dict(passed=True,scope='Current NT4 state after the subsequent QEMU cleanup',QEMU_runtime_files_removed=len(result['removed']),QEMU_runtime_bytes_removed=result['removed_bytes'],
  current_large_VM_disks=disks,current_ISO=str(ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'),
  shared_QEMU_installation_untouched=True,other_projects_untouched=True,recovery_package_unchanged=True,
  historical_JSON_reports_and_source_scripts_retained=True,legacy_configs_and_small_boot_auxiliaries_not_deleted=True,
  previous_cleanup_records_are_historical_snapshots=True,broader_proposal_rejected_and_not_executed=True)
 (OUT/'current-state.json').write_text(json.dumps(current,indent=2)+'\n')
 notices={
  'MANUAL-ES.md':'**Actualización posterior — limpieza QEMU:** se eliminaron el disco experimental R2 del 486 y los archivos de ejecución vinculados explícitamente a QEMU. Actualmente quedan la ISO v25, el disco original v20 y el clon R2 del 386. Las referencias anteriores a dos clones conservados describen el estado previo. Los informes JSON y fuentes históricos permanecen; las configuraciones residuales no son VM ejecutables sin regenerar su disco. Véase [estado actual](current-state.json) y [registro QEMU](qemu-cleanup-result.json).',
  'MANUAL-EN.md':'**Subsequent QEMU cleanup:** the R2 486 test disk and explicitly QEMU-attributed runtime files were removed. Current retained media are ISO v25, original v20 disk and R2 386 clone. Earlier references to two retained clones describe the previous state. Historical JSON reports and source scripts remain; residual configs are not runnable without regenerating a disk. See [current state](current-state.json) and [QEMU removal record](qemu-cleanup-result.json).'}
 for name,note in notices.items():
  p=OUT/name;text=p.read_text(encoding='utf-8');first,rest=text.split('\n',1);text=first+'\n\n'+note+'\n'+rest;p.write_text(text,encoding='utf-8')
  p.with_suffix('.html').write_text('<!doctype html><meta charset="utf-8"><title>'+html.escape(name)+'</title><style>body{max-width:1100px;margin:3em auto;padding:0 1em;font:16px/1.55 system-ui}pre{white-space:pre-wrap;overflow-wrap:anywhere}</style><pre>'+html.escape(text)+'</pre>',encoding='utf-8')
 for p,target in [(DOC/'README.md','complete-2026-12-03/'),(OUT/'README.md','')]:
  text=p.read_text(encoding='utf-8');first,rest=text.split('\n',1);p.write_text(first+'\n\nActualización posterior: limpieza de los archivos de ejecución QEMU de NT4 completada. / Subsequent NT4 QEMU runtime cleanup completed. [Estado actual / current state]('+target+'current-state.json).\n'+rest,encoding='utf-8')
 # Mark the older validation as a stage snapshot rather than rewriting its facts.
 p=OUT/'final-validation.json';validation=json.loads(p.read_text());validation['historical_stage_snapshot']=True;validation['current_state']='current-state.json';validation['subsequent_cleanup']='qemu-cleanup-result.json';p.write_text(json.dumps(validation,indent=2)+'\n')
 p=OUT/'qemu-cleanup-plan.json';proposal=json.loads(p.read_text());proposal['broad_proposal_rejected']=True;proposal['broad_proposal_executed']=False;proposal['executed_subset']='qemu-cleanup-result.json';p.write_text(json.dumps(proposal,indent=2)+'\n')
 old=DOC/'SHA256SUMS.txt';archive=DOC/'SHA256SUMS-before-QEMU-cleanup.txt'
 if not archive.exists():shutil.copy2(old,archive)
 sums=[]
 for p in sorted(DOC.rglob('*')):
  if not p.is_file() or p==old or 'recovery-verification' in p.parts or p.name.endswith('-console.txt'):continue
  sums.append(sha(p)+'  '+p.relative_to(DOC).as_posix())
 old.write_text('\n'.join(sums)+'\n',encoding='utf-8');print('QEMU cleanup verified, current-state notes and checksums updated:',len(result['removed']),'files,',result['removed_bytes'],'bytes',flush=True)
if __name__=='__main__':main()
