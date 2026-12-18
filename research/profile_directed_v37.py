"""Private clone, branch-directed USER32 load and bounded code-read observer."""
import profile_user_v36 as p
from superopt_v37 import OUT,ROOT,atomic_json,core
from arithmetic_lite_v23 import decode_lite
import inspect,json,os,sys,struct,shutil
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_MEM,X86_OP_REG
from capstone import CS_AC_READ

TAG=os.environ.get('NT4_DIRECTED37_TAG','');assert TAG in ['', '-r2']
p.OUT=OUT;p.TAG=TAG;p.LAB=OUT/'workload-lab';p.RUNTIME=OUT/('profile-runtime'+TAG);p.VM=p.RUNTIME/'vm'
p.CONFIG=OUT/('runtime-targets'+TAG+'.txt');p.REPORT='v37-directed-USER32-NTVDM'+TAG
def artifact(name):return OUT/(name+TAG+'.json')

def build():
    # The diagnostic uses a private VM desktop; all work-area changes restored.
    header=(ROOT/'workload_user_v36.h').read_text()
    header=header.replace('char text[1024];int result;','static char text[4096];int result;RECT saved,small;BOOL got;')
    header=header.replace('    for(i=0;i<24;i++) {','    got=SystemParametersInfoA(SPI_GETWORKAREA,0,&saved,0);Nt4User36[14]=got;\n    for(i=0;i<12;i++) {')
    header=header.replace('DWORD length=(i%4==0)?12:(i%4==1)?60:(i%4==2)?180:600;','DWORD length=(i%4==0)?12:(i%4==1)?512:(i%4==2)?1536:3072;\n        if(got){small=saved;if(i>=4){small.right=small.left+320;small.bottom=small.top+((i<8)?160:80);}Nt4User36[15]=SystemParametersInfoA(SPI_SETWORKAREA,0,&small,0);}')
    header=header.replace("(j%40==39)?'\\n':(j%8==7)?' ':'A'+j%26","(j%8==7)?'\\n':'A'+j%26")
    header=header.replace('NT4 v36 private USER32 measurement','NT4 v37 branch-directed layout')
    header=header.replace('UnhookWindowsHookEx(hook);return FALSE;','if(got)SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);UnhookWindowsHookEx(hook);return FALSE;')
    header=header.replace('    UnhookWindowsHookEx(hook);Nt4User36[0]','    if(got)Nt4User36[16]=SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);\n    UnhookWindowsHookEx(hook);Nt4User36[0]')
    p.LAB.mkdir(exist_ok=True);(p.LAB/'directed.h').write_text(header)
    code=inspect.getsource(p.build).replace("(ROOT/'workload_user_v36.h').read_text()","(LAB/'directed.h').read_text()")
    exec(compile(code,'<v37 directed diagnostic>','exec'),p.__dict__);p.build()

def configure_observer():
    import pefile
    targets=json.loads(p.CONFIG.with_suffix('.json').read_text());maps={r['module']:r['base'] for r in targets}
    specs=[];ranges=[];coverage=[];regs=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];reg16=['ax','cx','dx','bx','sp','bp','si','di']
    def reg(i,r):
        if not r:return -1
        name=i.reg_name(r);return regs.index(name) if name in regs else reg16.index(name) if name in reg16 else None
    for module in ['user32.dll','ntvdm.exe']:
        raw=(OUT/'loaded-payloads'/module).read_bytes();pe,d,protected,reach=decode_lite(raw);base=maps[module];mapped=p.profiler.rebased(pe,base);eligible=0;skipped=[]
        # Every reachable explicit read or MOVS in these two modules; implicit
        # stack, unknown instruction boundaries and other modules remain open.
        for at in sorted(reach):
            i=d[at];kind=0;mem=None
            if i.mnemonic.split()[-1].startswith('movs') and i.id in [cs.x86.X86_INS_MOVSB,cs.x86.X86_INS_MOVSW,cs.x86.X86_INS_MOVSD]:
                memories=[o for o in i.operands if o.type==X86_OP_MEM]
                if len(memories)==2:mem=memories[-1];kind=2
            elif i.mnemonic not in ['lea','nop']:
                reads=[o for o in i.operands if o.type==X86_OP_MEM and o.access&CS_AC_READ]
                if len(reads)==1:mem=reads[0];kind=1
                elif len(reads)>1:skipped.append(dict(rva=at,reason='multiple explicit reads'))
            if kind:
                b=reg(i,mem.mem.base);index=reg(i,mem.mem.index)
                if b is None or index is None:skipped.append(dict(rva=at,reason='unmodelled address register'));continue
                segname=i.reg_name(mem.mem.segment) if mem.mem.segment else ('ss' if b in [4,5] else 'ds')
                segment=['es','cs','ss','ds','fs','gs'].index(segname)
                specs.append(f'{base+at:x} {b} {index} {mem.mem.scale or 1} {mem.mem.disp&0xffffffff:x} {segment} {mem.size} {int(i.addr_size==2)} {kind} {int(0xf3 in i.prefix or 0xf2 in i.prefix)} {mapped[at:at+i.size].hex()}');eligible+=1
        watch=[r for r in targets if r['module']==module and r['kind']=='arithmetic-window']
        for r in watch:ranges.append((r['pc'],r['pc']+r['expected_size']))
        coverage.append(dict(module=module,sha256=core.sha(raw),reachable_decoded_instructions=len(reach),configured_read_or_copy_sites=eligible,skipped=skipped))
        if module=='user32.dll':
            for at in [0x222ec,0x222fc]:
                i=d[at];expected=mapped[at:at+i.size].hex()
                if TAG and at==0x222fc:expected='8bc76bc0068d3cbf83c004'
                specs.append(f'{base+at:x} -1 -1 1 0 3 0 0 3 0 {expected}')
    (OUT/('observer-sites'+TAG+'.txt')).write_text('\n'.join(specs)+'\n');(OUT/('observer-ranges'+TAG+'.txt')).write_text(''.join(f'{a:x} {b:x}\n' for a,b in ranges))
    meta=json.loads((p.LAB/'workload.json').read_text());dll=pefile.PE(str(p.LAB/'NT4PERF.DLL'));cookie=dll.OPTIONAL_HEADER.ImageBase+meta['exports']['Nt4User36']+28
    atomic_json(artifact('observer-coverage'),dict(modules=coverage,ranges=ranges,cookie_va=cookie,complete=False,blockers=['undecoded and indirect entries','other modules and dynamically generated instructions','implicit reads including stack','TLB/physical aliases','aborted reads and wraparound','observed workload is not all possible execution','MMU watchpoints not implemented; dispatch effective addresses only']))

def prepare():
    shutil.copy2(ROOT/'superopt-v36/ntvdm-discovery.json',OUT/'ntvdm-discovery.json')
    final_config=p.CONFIG;p.CONFIG=OUT/('initial-targets'+TAG+'.txt')
    p.prepare()
    # Reuse the validated eight-second DOS time polling payload in the new copy.
    p.prep.put_guest(p.VM/'disk-cas-lab.img','/WINNT/SYSTEM32/N35TEXT.COM',(ROOT/'superopt-v36/N36TEXT.COM').read_bytes())
    rows=json.loads(p.CONFIG.with_suffix('.json').read_text());base=next(r['base'] for r in rows if r['module']=='user32.dll')
    import pefile
    pe=pefile.PE(str(OUT/'loaded-payloads/user32.dll'));mapped=p.profiler.rebased(pe,base)
    for at in [0x222ec,0x222ee,0x22361]:rows.append(dict(module='user32.dll',rva=at,pc=base+at,base=base,cr3=0,kind='branch-gate',expected=mapped[at:at+8].hex(),expected_size=8,source_sha256=core.sha((OUT/'loaded-payloads/user32.dll').read_bytes()),preferred_window_matches=True,kernel_global=False))
    if TAG:
        from cache_cas_v35 import Lemmas35
        old=bytes.fromhex(rows[0]['expected']);new=bytes.fromhex('8bc76bc0068d3cbf83c004');proof=Lemmas35().prove(old,new);assert proof['proved']
        manifest=json.loads((ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json').read_text());patch=next(r for r in manifest['early_rows'] if r.get('rva') in [0x22301,'0x22301'])
        atomic_json(artifact('runtime-variant'),dict(old=old.hex(),new=new.hex(),proof=proof,historical_patch=patch,manifest_sha256=core.sha((ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json').read_bytes()),source_disk_sha256=rows[0]['source_sha256'],no_new_OS_patch_installed=True))
        rows.append(dict(rows[0],kind='arithmetic-window-runtime',expected=new.hex(),expected_origin='historical CPU initialization patch, independently revalidated',preferred_window_matches=False,runtime_manifest=str(artifact('runtime-variant'))))
    p.CONFIG=final_config;p.profiler.config(p.CONFIG,rows);configure_observer()
    ready=json.loads(artifact('profile-prepared').read_text());ready['config']=str(p.CONFIG);ready['DOS_payload_sha256']=core.sha((ROOT/'superopt-v36/N36TEXT.COM').read_bytes());atomic_json(artifact('profile-prepared'),ready)

def run(exe_override=None,calibration_override=None):
    assert not (p.RUNTIME/'reports'/p.REPORT/'result.json').exists(),'Keep completed execution evidence; choose a fresh revision before another boot'
    p.PRIVATE_OBSERVER_EXE=Path(exe_override) if exe_override else OUT/'observer/86Box.exe'
    calpath=Path(calibration_override) if calibration_override else OUT/'observer-calibration/result.json'
    calibration=json.loads(calpath.read_text());assert calibration['passed'] and calibration['exe_sha256']==core.sha(p.PRIVATE_OBSERVER_EXE.read_bytes()),'Calibrate the exact observer binary before using it'
    os.environ['NT4_OBSERVER37_CFG']=str(OUT/('observer-sites'+TAG+'.txt'));os.environ['NT4_OBSERVER37_RANGES']=str(OUT/('observer-ranges'+TAG+'.txt'))
    os.environ['NT4_OBSERVER37_COOKIE']=format(json.loads(artifact('observer-coverage').read_text())['cookie_va'],'x')
    summary_code=inspect.getsource(p.summary).replace("'<16I'","'<17I'").replace("+at,64,","+at,68,")
    exec(compile(summary_code,'<v37 includes restoration result>','exec'),p.__dict__)
    code=inspect.getsource(p.run).replace("ROOT/'superopt-v34/profiler/86Box.exe'","PRIVATE_OBSERVER_EXE").replace("cpu_label='am386-dx40-v36-USER32-NTVDM'","cpu_label='am386-dx40-v37-directed-observer'")
    exec(compile(code,'<v37 invisible directed execution>','exec'),p.__dict__);p.run()

def analyze():
    p.analyze();file=artifact('frequency-profile');meta=json.loads(file.read_text());counts={}
    for s in meta['sources']:
        for n,pc,cr3,attempts,hits,mismatch,unreadable,contexts,overflow in s['last_complete']['targets']:
            c=counts.setdefault(n,dict(attempts=0,mismatch=0,unreadable=0));c['attempts']+=attempts;c['mismatch']+=mismatch;c['unreadable']+=unreadable
    report=json.loads(Path(meta['source_report']).read_text());maps={r['module']:r['base'] for r in report['loaded_user_modules']}
    for n,r in enumerate(meta['targets']):
        r.update(counts[n])
        if r.get('expected_origin'):
            proof=json.loads(Path(r['runtime_manifest']).read_text());bound=maps.get(r['module'])==r['base'] and proof['proof']['proved'] and r['expected']==proof['new']
            r['frequency_eligible']=bool(bound and meta['setup_precedes_launch'] and not r['mismatch'] and not r['unreadable']);r['status']='verified-runtime-variant-frequency' if r['frequency_eligible'] and r['hits'] else 'runtime-variant-not-verified'
        elif r['mismatch'] and not r['hits']:r['frequency_eligible']=False;r['status']='executed-address-but-expected-bytes-mismatch'
    atomic_json(file,meta)
if __name__=='__main__':{'build':build,'prepare':prepare,'run':run,'analyze':analyze}[sys.argv[1]]()
