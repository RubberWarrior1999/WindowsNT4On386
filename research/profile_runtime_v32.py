"""Invisible real-retirement profiles; no QEMU and no writes to kept media."""
from superopt_v32 import *
import boolean_bench_v24 as b
import boot_86box_private_v14 as private
import os,shutil,struct,hashlib
RUNTIME=DEST/'profile-runtime'
DEPS=ROOT.parent/'86box-ezra-local/deps/ucrt64'
APP=ROOT.parent/'86box-eisa-master-local/app'
def setup():
 assert json.loads((DEST/'profiler/manifest.json').read_text())['experimental_profiler']
 exe=RUNTIME/'emulator52/86Box.exe';exe.parent.mkdir(parents=True,exist_ok=True)
 if not exe.exists():shutil.copy2(DEST/'profiler/86Box.exe',exe)
 assert core.sha(exe.read_bytes())==json.loads((DEST/'profiler/manifest.json').read_text())['exe_sha256']
 os.environ['PATH']=str(APP)+';'+str(DEPS/'bin')+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(APP/'plugins/platforms')
 private.ROOT=RUNTIME
 (RUNTIME/'reports').mkdir(exist_ok=True)
 if not (RUNTIME/'emulator52/roms').exists():shutil.copytree(ROOT/'emulator52/roms',RUNTIME/'emulator52/roms')
def config(path,rows):
 text=''.join(f"{r['pc']:x} {r.get('cr3',0):x} {n:x}\n" for n,r in enumerate(rows))
 if path.exists():
  assert path.read_text()==text and json.loads(path.with_suffix('.json').read_text())==rows
  return path
 path.write_text(text)
 path.with_suffix('.json').write_text(json.dumps(rows,indent=2)+'\n');return path
def read_counts(cfg):
 results=[]
 for path in cfg.parent.glob(cfg.name+'.*.jsonl'):
  complete=[]
  for line in path.read_text().splitlines():
   try:r=json.loads(line)
   except ValueError:continue
   if r.get('epoch')==r.get('end_epoch') and r.get('version')==1:complete.append(r)
  if complete:results.append(dict(file=str(path),sha256=core.sha(path.read_bytes()),last_complete=complete[-1],publications=len(complete)))
 return results
def calibration():
 setup();b.BENCH=DEST/'profile-calibration';b.PROFILES=[b.PROFILES[0]];b.CASES=[];b.build()
 prefix='mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;mov [0x80008],edx;mov dword ptr [0x80000],0x32c00001;mov ecx,1000;'
 start=0x10000+len(core.assemble(prefix,0x10000));code=prefix+'countloop:inc eax;dec ecx;jnz countloop;mov ecx,700000;flushloop:nop;dec ecx;jnz flushloop;mov dword ptr [0x80000],0x32c0d00d;stop:hlt;jmp stop;'
 payload=bytearray(core.assemble(code,0x10000));payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
 folder=b.BENCH/'am386-dx40';romfile=next((folder/'roms/machines/asus386').glob('*.bin'));rom=bytearray(romfile.read_bytes());rom[0x1000:0x1000+len(payload)]=payload;romfile.write_bytes(rom)
 cfg=config(DEST/'profile-calibration-targets.txt',[dict(name='INC target',pc=start,expected=1000),dict(name='DEC target',pc=start+1,expected=1000),dict(name='middle of JNZ',pc=start+3,expected=0)])
 os.environ['NT4_PROFILE_V32_CFG']=str(cfg);sys.argv=[sys.argv[0],'calibration32-386-r2','60']
 def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]))
 private.main(vm_dir=folder,summary_fn=summary,stop_when=lambda r:r['marker']=='0x32c0d00d',cpu_label='am386-dx40-profile')
 results=read_counts(cfg);assert results
 total=collections.Counter()
 for result in results:
  for ident,pc,cr3,hits in result['last_complete']['targets']:total[ident]+=hits
 assert [total[n] for n in range(3)]==[1000,1000,0],total
 (DEST/'profiler/calibration.json').write_text(json.dumps(dict(passed=True,known_retired_counts=[1000,1000,0],observed=[total[n] for n in range(3)],profiles=results,ROM_sha256=core.sha(rom),invisible=True,interior_byte_not_counted=True,not_a_timing_result=True),indent=2)+'\n');print('Retirement profiler calibration passed [1000,1000,0]',flush=True)

def prepare():
 setup();assert json.loads((DEST/'profiler/calibration.json').read_text())['passed'];source=ROOT/'vm/arith-v23-maxperf30-r2-386';target=RUNTIME/'vm';assert not target.exists();target.mkdir();before=core.sha((source/'disk-cas-lab.img').read_bytes())
 for name in ['disk-cas-lab.img','boot-cd-classic.img','86box.cfg']:shutil.copy2(source/name,target/name)
 shutil.copytree(source/'nvr',target/'nvr')
 assert 'cpu_use_dynarec = 0' in (target/'86box.cfg').read_text();assert before==core.sha((source/'disk-cas-lab.img').read_bytes())
 baseline=json.loads((ROOT/'reports/maxperf30-r2-386-run2/runtime-verified.json').read_text());bases={m['module']:int(m['base'],16) for m in baseline['modules'] if m.get('loaded')};rows=[];seen=set()
 def add(module,rva,kind,old=None):
  if module not in bases:return
  key=module,rva
  if key in seen:return
  seen.add(key);rows.append(dict(module=module,rva=rva,pc=bases[module]+rva,kind=kind,source_bytes=old,cr3=0,kernel_global_mapping=bases[module]>=0x80000000))
 for r in json.loads((DEST/'queue.json').read_text()):
  add(r['module'],r['location'],'window-entry',r['old']);add(r['module'],r['target_rva'],'candidate-instruction')
 for module in ['ntoskrnl.exe','up-win32k.sys','vga.dll']:
  meta_path=ROOT/'kernel-386-v20'/('win32k.sys.static.json' if module=='up-win32k.sys' else module+'.static.json');m=json.loads(meta_path.read_text())
  for op in m.get('operations',[]):
   add(module,op['rva'],'helper-original-'+op.get('operation','unknown'));add(module,op['stub_rva'],'helper-stub-'+op.get('operation','unknown'))
 assert len(rows)<=4096;cfg=config(DEST/'NT4-profile-targets.txt',rows)
 (DEST/'profile-prepared.json').write_text(json.dumps(dict(source_vm=str(source),source_disk_sha256=before,clone=str(target),targets=len(rows),config=str(cfg),config_sha256=core.sha(cfg.read_bytes()),module_bases=bases,requires_post_boot_runtime_binding=True,CPU='am386-dx40',dynarec=False,workload='Power-on, NT4 boot, GDI worker and Unicode worker of the retained R2 clone; not a representative interactive session.'),indent=2)+'\n');print('Private profiler VM prepared',len(rows),'targets',flush=True)

def run():
 setup();import unicode_guest_v25 as guest
 cfg=DEST/'NT4-profile-targets.txt';os.environ['NT4_PROFILE_V32_CFG']=str(cfg);sys.argv=[sys.argv[0],'nt4-profile32-386-run1','300']
 private.main(vm_dir=RUNTIME/'vm',summary_fn=guest.summary,first_capture_seconds=60,stop_when=lambda r:r.get('worker_marker')=='0x23a0d00d' and r.get('unicode_marker')=='0x25b0d00d',cpu_label='am386-dx40-private-profiler')
 capture=json.loads((RUNTIME/'reports/nt4-profile32-386-run1/result.json').read_text());profiles=read_counts(cfg);assert profiles
 (DEST/'raw-frequency-profile.json').write_text(json.dumps(dict(CPU='am386-dx40',workload='boot + private GDI/Unicode diagnostic workers',source=profiles,targets=json.loads(cfg.with_suffix('.json').read_text()),guest_capture=str(RUNTIME/'reports/nt4-profile32-386-run1/result.json'),guest_workload_completed=capture.get('unicode_marker')=='0x25b0d00d',kind='retired_instruction_counts',window='Power-on through last complete profiler publication, not unflushed suffix',not_representative_desktop_profile=True,needs_runtime_source_binding=True,not_timing_data=True),indent=2)+'\n');print('Real NT4 dynamic counts captured',len(profiles),'engines',flush=True)
if __name__=='__main__':{'calibrate':calibration,'prepare':prepare,'run':run}[sys.argv[1]]()
