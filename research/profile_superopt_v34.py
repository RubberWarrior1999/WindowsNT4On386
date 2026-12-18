"""Invisible v34 profiling on a fresh copy; per-hit window bytes and CR3 counts."""
from superopt_v34 import *
import os,shutil,struct,inspect
import boot_86box_private_v14 as helper
from test_static_386_v14 import rebased
RUNTIME=DEST/'profile-runtime';APP=ROOT.parent/'86box-eisa-master-local/app';DEPS=ROOT.parent/'86box-ezra-local/deps/ucrt64'

def setup(vm,exe_path=None):
    exe=Path(exe_path) if exe_path else DEST/'profiler/86Box.exe';assert exe.exists()
    os.environ['PATH']=str(APP)+';'+str(DEPS/'bin')+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(APP/'plugins/platforms')
    RUNTIME.mkdir(exist_ok=True);(RUNTIME/'reports').mkdir(exist_ok=True)
    rompath=vm/'roms' if (vm/'roms').exists() else ROOT/'superopt-v32/profile-runtime/emulator52/roms'
    namespace=dict(helper.__dict__);namespace.update(ROOT=RUNTIME,PRIVATE_EXE=exe,ROMPATH=rompath)
    code=inspect.getsource(helper.main).replace("exe=ROOT/'emulator52/86Box.exe'","exe=PRIVATE_EXE").replace("args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log')]","args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]")
    exec(compile(code,'<v34-private-process-launcher>','exec'),namespace);return namespace['main']

def counts(cfg):
    sources=[]
    for file in cfg.parent.glob(cfg.name+'.*.jsonl'):
        complete=[]
        for line in file.read_text().splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('version')==34 and r.get('epoch')==r.get('end_epoch'):complete.append(r)
        if complete:sources.append(dict(file=str(file),sha256=core.sha(file.read_bytes()),publications=len(complete),last_complete=complete[-1]))
    return sources
def config(file,rows):
    assert len(rows)<=4096
    text=''.join(f"{r['pc']:x} {r.get('cr3',0):x} {n:x} {r['expected']}\n" for n,r in enumerate(rows))
    assert not file.exists();file.write_text(text);file.with_suffix('.json').write_text(json.dumps(rows,indent=2)+'\n');return file

def calibrate():
    import boolean_bench_v24 as b
    b.BENCH=DEST/'profile-calibration';b.PROFILES=[b.PROFILES[0]];b.CASES=[];b.build();vm=b.BENCH/'am386-dx40'
    video=vm/'roms/video'
    if not video.exists():shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms/video',video)
    prefix='mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;mov [0x80008],edx;mov ecx,1000;'
    at=0x10000+len(core.assemble(prefix,0x10000));code=prefix+'loop1:inc eax;dec ecx;jnz loop1;mov ecx,3000000;flushloop:nop;dec ecx;jnz flushloop;mov dword ptr [0x80000],0x34c0d00d;stop:hlt;jmp stop;'
    payload=bytearray(core.assemble(code,0x10000));payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    romfile=next((vm/'roms/machines/asus386').glob('*.bin'));rom=bytearray(romfile.read_bytes());rom[0x1000:0x1000+len(payload)]=payload;romfile.write_bytes(rom)
    rows=[dict(pc=at,expected='40'),dict(pc=at+1,expected='49'),dict(pc=at+3,expected='75'),dict(pc=at,expected='41')]
    cfg=config(DEST/'calibration-targets-r2.txt',rows);os.environ['NT4_PROFILE_V32_CFG']=str(cfg);sys.argv=[sys.argv[0],'v34-calibration-386-r2','90'];main=setup(vm)
    def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]))
    main(vm_dir=vm,summary_fn=summary,stop_when=lambda r:r['marker']=='0x34c0d00d',cpu_label='am386-dx40-v34-calibration')
    source=counts(cfg);assert len(source)==1;targets=source[0]['last_complete']['targets'];actual=[r[4] for r in targets]
    assert actual==[1000,1000,0,0] and targets[3][5]==1000
    assert all(sum(n for _,n in r[7])+r[8]==r[4] and r[3]==r[4]+r[5]+r[6] for r in targets)
    (DEST/'profiler/calibration.json').write_text(json.dumps(dict(passed=True,observed=actual,wrong_byte_mismatch=targets[3][5],CR3_histograms_checked=True,interior_instruction_byte_never_counted=True,source=source,ROM_sha256=core.sha(rom),invisible=True),indent=2)+'\n');print('v34 calibration PASS [1000,1000,0,0], mismatches1000',flush=True)

def prepare():
    assert json.loads((DEST/'profiler/calibration.json').read_text())['passed'];RUNTIME.mkdir(exist_ok=True);target=RUNTIME/'vm';assert not target.exists();target.mkdir()
    source=ROOT/'vm/arith-v23-maxperf30-r2-386';before=core.sha((source/'disk-cas-lab.img').read_bytes())
    for n in ['disk-cas-lab.img','boot-cd-classic.img','86box.cfg']:shutil.copy2(source/n,target/n)
    shutil.copytree(source/'nvr',target/'nvr');assert 'cpu_use_dynarec = 0' in (target/'86box.cfg').read_text()
    maps=json.loads((DEST/'baseline-mappings.json').read_text());mappings={m['module']:m for m in maps['mappings']};inventory=json.loads((DEST/'inventory.json').read_text());rows=[];seen={};images={};unloaded=collections.Counter()
    def add(module,rva,size,kind,old=None):
        if module=='win32k.sys' or module=='ntkrnlmp.exe':return
        runtime_name=module.removeprefix('up-');m=mappings.get(runtime_name)
        if not m:unloaded[module]+=1;return
        if module not in images:
            file=ROOT/'maxperf-v30/revision2/profile386/full'/module
            if not file.exists():return
            raw=file.read_bytes();p=pefile.PE(data=raw);images[module]=(p,rebased(p,m['base']),core.sha(raw))
        p,image,digest=images[module];size=min(size,64);pc=m['base']+rva
        if pc in seen:return
        expected=image[rva:rva+size];assert len(expected)==size
        row=dict(module=module,rva=rva,pc=pc,cr3=0,kind=kind,expected=expected.hex(),expected_size=size,source_sha256=digest,
            original_window=old,preferred_window_matches=old is None or p.get_data(rva,len(bytes.fromhex(old))).hex()==old,
            kernel_global=m['kernel'],base=m['base'])
        seen[pc]=len(rows);rows.append(row)
    # Explicit GDI candidate first, followed by the complete bounded inventory.
    gdi=next(r for r in json.loads((DEST/'queue.json').read_text()) if r['module']=='gdi32.dll' and r['location']==0x16d32)
    add(gdi['module'],gdi['location'],len(bytes.fromhex(gdi['old'])),'window-entry',gdi['old'])
    for r in inventory['sites']:
        add(r['module'],r['location'],len(bytes.fromhex(r['old'])),'window-entry',r['old']);add(r['module'],r['target_rva'],8,'multiply-site')
    for r in json.loads((ROOT/'superopt-v32/NT4-profile-targets.json').read_text()):
        if r['module'] in ['gdi32.dll','up-win32k.sys','vga.dll','vga.sys','videoprt.sys','ntfs.sys','ntoskrnl.exe']:
            add(r['module'],r['rva'],len(bytes.fromhex(r['source_bytes'])) if r.get('source_bytes') else 8,r['kind'],r.get('source_bytes'))
    cfg=config(DEST/'NT4-profile-targets.txt',rows)
    (DEST/'profile-prepared.json').write_text(json.dumps(dict(source_vm=str(source),source_disk_sha256=before,clone=str(target),config=str(cfg),config_sha256=core.sha(cfg.read_bytes()),targets=len(rows),unloaded_modules=dict(unloaded),
        CPU='am386-dx40',dynarec=False,per_hit_expected_bytes=True,CR3_contexts_per_target=16,physical_walk_limit='32-bit 4K pages, installed contiguous RAM excluding ISA hole; no guest reads or page-table writes. PSE unsupported. Not a private-TLB fetch proof.',
        workload='Power-on, boot and unchanged private offscreen GDI/Unicode workers of a fresh R2 clone; not a complete application workload.'),indent=2)+'\n');print('v34 target list',len(rows),'unloaded',dict(unloaded),flush=True)

def run():
    import unicode_guest_v25 as guest
    vm=RUNTIME/'vm';main=setup(vm);cfg=DEST/'NT4-profile-targets.txt';os.environ['NT4_PROFILE_V32_CFG']=str(cfg);sys.argv=[sys.argv[0],'v34-profile-386-run1','360']
    main(vm_dir=vm,summary_fn=guest.summary,first_capture_seconds=60,stop_when=lambda r:r.get('worker_marker')=='0x23a0d00d' and r.get('unicode_marker')=='0x25b0d00d',cpu_label='am386-dx40-v34-byte-profiler')
    capture=json.loads((RUNTIME/'reports/v34-profile-386-run1/result.json').read_text());assert capture['bugcheck'][0]=='0x0' and capture.get('unicode_cases')==390
    assert capture['unicode_output_history_sha256']=='8f86248ade7eb5b3fc895c7722e6b25232df5647131c335758bb38887c983b85'
    sources=counts(cfg);assert sources
    rows=json.loads(cfg.with_suffix('.json').read_text());acc={n:dict(attempts=0,hits=0,mismatch=0,unreadable=0,overflow=0,contexts=collections.Counter()) for n in range(len(rows))}
    for source in sources:
        for ident,pc,cr3_filter,attempts,hits,mismatch,unreadable,contexts,overflow in source['last_complete']['targets']:
            assert pc==rows[ident]['pc'] and cr3_filter==rows[ident]['cr3'];assert attempts==hits+mismatch+unreadable and hits==sum(n for _,n in contexts)+overflow
            a=acc[ident]
            for key,value in [('attempts',attempts),('hits',hits),('mismatch',mismatch),('unreadable',unreadable),('overflow',overflow)]:a[key]+=value
            a['contexts'].update(dict(contexts))
    output=[]
    for n,row in enumerate(rows):
        a=acc[n];a['contexts']=[dict(cr3=k,hits=v) for k,v in sorted(a['contexts'].items())];output.append(dict(row,**a))
    result=dict(passed=True,CPU='am386-dx40',sources=sources,targets=output,guest_capture=str(RUNTIME/'reports/v34-profile-386-run1/result.json'),
        bytes_attested_by_readonly_physical_page_walk=True,not_a_TLB_or_instruction_fetch_proof=True,CR3_is_not_a_process_lifetime_identifier=True,
        complete_published_prefix_only=True,guest_workload_completed=True,unicode_cases=390,whole_OS_gain=False,used_QEMU=False)
    (DEST/'frequency-profile.json').write_text(json.dumps(result,indent=2)+'\n');print('v34 profile completed',sum(r['hits']>0 for r in output),'positive watched sites',flush=True)
if __name__=='__main__':{'calibrate':calibrate,'prepare':prepare,'run':run}[sys.argv[1]]()
