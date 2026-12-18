"""Build a distinct diagnostic and a cloned invisible NT4/NTFS/display experiment."""
from superopt_v34 import *
from cache_cas_v35 import OUT,atomic_json
import build_workload_v34 as builder
import prepare_workload_v34 as prep
import run_workload_v34 as runner
import profile_superopt_v34 as profiler
from inspect_installed_boot import FAT16
import inspect,shutil,os
LAB=OUT/'workload-lab';RUNTIME=OUT/'workload-runtime';VM=RUNTIME/'vm'
VDM_OBSERVATIONS=[]

def build():
    LAB.mkdir(parents=True,exist_ok=True)
    original=(ROOT/'workload_ntfs_v34.c').read_text();extra=(ROOT/'workload_ntvdm_v35.h').read_text()+'\n'+(ROOT/'workload_extra_v35.h').read_text()
    source=original.replace('volatile DWORD Nt4PerfState[64];','volatile DWORD Nt4PerfState[64] __attribute__((aligned(256)));')
    source=source.replace('static DWORD WINAPI worker(void*unused)',extra+'\nstatic DWORD WINAPI worker(void*unused)')
    source=source.replace('    Nt4PerfState[0]=0x34e0d00d;','    if(!expanded35(drive[0]))return fail(50);\n    Nt4PerfState[0]=0x34e0d00d;')
    (LAB/'workload_extended_v35.c').write_text(source)
    code=inspect.getsource(builder.main).replace("ROOT/'workload_ntfs_v34.c'","LAB/'workload_extended_v35.c'")
    scope=dict(builder.__dict__,LAB=LAB);exec(compile(code,'<v35 diagnostic build>','exec'),scope);scope['main']()
    # Explicit mode13 graphics and VGA DAC port writes, then restore text mode.
    com=assemble('mov ax,0x13;int 0x10;mov ax,0xa000;mov es,ax;xor di,di;mov cx,32000;mov al,3;rep stosb;mov dx,0x3c8;xor al,al;out dx,al;inc dx;mov cx,96;palette:mov al,cl;and al,63;out dx,al;loop palette;mov ax,3;int 0x10;mov ax,0x4c00;int 0x21',16)
    (LAB/'N35VGA.COM').write_bytes(com)
    for graphical in [False,True]:
        name='N35GFX' if graphical else 'N35TEXT';filename=(name+'.LOG\0').encode();message=b'NT4 DOS text test$'
        body='push cs;pop ds;cld;mov byte ptr [stage+256],1;call checkpoint;'
        if graphical:body+='mov ax,0x13;int 0x10;mov byte ptr [stage+256],2;call checkpoint;mov ax,0xa000;mov es,ax;xor di,di;mov cx,32000;mov al,3;rep stosb;mov dx,0x3c8;xor al,al;out dx,al;inc dx;mov cx,96;palette:mov al,cl;and al,63;out dx,al;loop palette;mov byte ptr [stage+256],3;call checkpoint;mov ax,3;int 0x10;mov byte ptr [stage+256],4;call checkpoint;'
        else:body+='mov dx,message+256;mov ah,9;int 0x21;mov ah,15;int 0x10;mov byte ptr [stage+256],2;call checkpoint;'
        body+='mov ax,0x4c00;int 0x21;checkpoint:push ax;push bx;push cx;push dx;mov dx,logname+256;xor cx,cx;mov ax,0x3c00;int 0x21;jc logdone;mov bx,ax;mov dx,stage+256;mov cx,1;mov ah,0x40;int 0x21;mov ah,0x3e;int 0x21;logdone:pop dx;pop cx;pop bx;pop ax;ret;stage:.byte 0;logname:.byte '+','.join(str(v) for v in filename)+';message:.byte '+','.join(str(v) for v in message)
        (LAB/(name+'.COM')).write_bytes(assemble(body,16))
    build_console_program()
    atomic_json(LAB/'source-contract.json',dict(source_sha256=core.sha(source.encode()),DLL_sha256=core.sha((LAB/'NT4PERF.DLL').read_bytes()),DOS_com_sha256=core.sha(com),DOS_code=com.hex(),no_host_window=True,guest_display_activity_intentional=True))

def build_console_program():
    import subprocess,ctypes
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-tree-loop-distribute-patterns','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables']
    env=dict(os.environ);env['PATH']=str(builder.BIN)+';'+env.get('PATH','');ctypes.windll.kernel32.SetErrorMode(3)
    def call(args):
        p=subprocess.run([str(x) for x in args],env=env,capture_output=True);assert p.returncode==0,(args,p.stdout,p.stderr);return p.stdout.decode()
    obj=LAB/'console.obj';call([builder.BIN/'gcc.exe',*flags,'-c',ROOT/'ntvdm_console_v35.c','-o',obj]);symbols=[]
    for line in call([builder.BIN/'nm.exe','-u',obj]).splitlines():
        n=line.split()[-1];assert n.startswith('__imp__'),n;symbols.append(n[7:])
    fs=FAT16(ROOT/'vm/arith-v23-maxperf30-r2-386/disk-cas-lab.img');raw=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL');fs.close();p=pefile.PE(data=raw);available={e.name.decode() for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(n.split('@')[0] in available for n in symbols)
    definition=LAB/'console-imports.def';definition.write_text('LIBRARY KERNEL32.DLL\nEXPORTS\n'+'\n'.join(symbols)+'\n');lib=LAB/'console-kernel.a';call([builder.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D','KERNEL32.DLL'])
    exe=LAB/'NT4VDM35.EXE';call([builder.BIN/'gcc.exe',*flags,'-nostdlib','-Wl,--entry,_entry@0,--subsystem,console:4.0,--major-os-version,4,--disable-dynamicbase,--disable-nxcompat',obj,lib,'-o',exe]);atomic_json(LAB/'console-build.json',dict(sha256=core.sha(exe.read_bytes()),source_sha256=core.sha((ROOT/'ntvdm_console_v35.c').read_bytes()),imports=symbols,i386=True,NT4_exports_verified=True))

def prepare():
    assert not VM.exists();VM.mkdir(parents=True)
    source=DEST/'workload-runtime/vm';inputs=[]
    for n in ['disk-cas-lab.img','boot-cd-classic.img','ntfs-secondary.img','86box.cfg']:
        p=source/n;inputs.append(dict(path=str(p),sha256=core.sha(p.read_bytes())));shutil.copy2(p,VM/n)
    shutil.copytree(source/'nvr',VM/'nvr')
    if (source/'roms').exists():shutil.copytree(source/'roms',VM/'roms')
    prep.VM=VM;prep.put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes());prep.put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/N35VGA.COM',(LAB/'N35VGA.COM').read_bytes())
    atomic_json(OUT/'workload-prepared.json',dict(inputs=inputs,experimental_clone=str(VM),previous_experiment_not_booted_or_written=True,ISO_untouched=True))

def summary(data):
    r=runner.summary(data);s=r.get('expanded_workload',{})
    if s.get('base'):
        import struct
        from verify_runtime_v17 import PresentCapture
        c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(r['kernel_base'],16);state=json.loads((LAB/'workload.json').read_text())['state_rva'];v=struct.unpack('<32I',c.read(s['base']+state,128,s['CR3']))
        s.update(extra_files=v[25],extra_bytes=v[26],directory_entries=v[27],extra_hash=v[28],screen_rounds=v[29],display_reset_status=hex(v[30]),DOS_status=hex(v[31]))
        meta=json.loads((LAB/'workload.json').read_text())
        if 'Nt4VdmState' in meta['exports']:
            try:
                q=struct.unpack('<112I',c.read(s['base']+meta['exports']['Nt4VdmState'],448,s['CR3']));r['NTVDM_suite']=dict(marker=hex(q[0]),desktop_open=q[1],thread_desktop_set=q[2],desktop_error=q[3],current_case=q[4],last_CreateProcess=q[5],last_error=q[6],last_wait=q[7],cases=[dict(mode=m,values=list(q[16+32*i:16+32*(i+1)])) for i,m in enumerate(['text','graphics-window','graphics-fullscreen'])])
            except ValueError as e:r['NTVDM_capture_pending']=str(e)
    for process in r.get('processes',[]):
        if process['name'].lower()!='ntvdm.exe':continue
        try:
            ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);peb=c.val(ep+0x18c);base=c.val(peb+8,cr3);header=c.read(base,64,cr3)
            if header[:2]!=b'MZ':continue
            nt=int.from_bytes(header[60:64],'little');pehead=c.read(base+nt,84,cr3);source=pefile.PE(str(OUT/'loaded-payloads/ntvdm.exe'))
            if pehead[:4]!=b'PE\0\0' or int.from_bytes(pehead[8:12],'little')!=source.FILE_HEADER.TimeDateStamp or int.from_bytes(pehead[80:84],'little')!=source.OPTIONAL_HEADER.SizeOfImage:continue
            record=dict(eprocess=process['eprocess'],CR3=cr3,base=base,PE_header_MZ=True,PE_timestamp_and_SizeOfImage_checked=True)
            if record not in VDM_OBSERVATIONS:VDM_OBSERVATIONS.append(record)
        except ValueError:pass
    r['NTVDM_mapping_observations']=VDM_OBSERVATIONS.copy();return r

def config():
    rows=json.loads((DEST/'expanded-profile-targets-r3.json').read_text());place=json.loads((DEST/'polytext-placement/placement.json').read_text())
    for r in rows:
        if r['module']=='gdi32.dll':r.update(reference_source_sha256=r['source_sha256'],source_sha256=place['output_sha256'],original_code_and_exports_kept=True)
    from arithmetic_lite_v23 import decode_lite
    seen={r['pc'] for r in rows}
    for module in ['ntfs.sys','ntoskrnl.exe','up-win32k.sys','gdi32.dll']:
        sample=next(r for r in rows if r['module']==module);base=sample['base']
        file=DEST/'polytext-placement/GDI32.DLL' if module=='gdi32.dll' else ROOT/'maxperf-v30/revision2/profile386/full'/module
        raw=file.read_bytes();p,d,protected,reach=decode_lite(raw);mapped=profiler.rebased(p,base)
        roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder}
        for at,(_,mn,args) in d.ins.items():
            if mn=='call':
                try:roots.add(int(args,16))
                except ValueError:pass
        # Bounded coverage, not a claim that every OS function is watched.
        for at in sorted(roots & reach)[:450]:
            if base+at in seen:continue
            seen.add(base+at);rows.append(dict(module=module,rva=at,pc=base+at,cr3=0,kind='function-entry',expected=mapped[at:at+8].hex(),expected_size=8,source_sha256=core.sha(raw),kernel_global=module!='gdi32.dll',base=base,preferred_window_matches=True,rooted_function_entry=True))
    assert len(rows)<=4096
    return profiler.config(OUT/'workload-targets.txt',rows)

def run():
    cfg=config();os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');profiler.RUNTIME=RUNTIME
    launch=profiler.setup(VM,DEST/'profiler/86Box.exe');sys.argv=[sys.argv[0],'v35-NTFS-display-386-run1','1200']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=1200,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-expanded-NTFS-display-DOS')

def retry():
    prep.VM=VM;prep.put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes())
    rows=json.loads((OUT/'workload-targets.json').read_text());cfg=profiler.config(OUT/'workload-targets-r2.txt',rows)
    os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');profiler.RUNTIME=RUNTIME
    launch=profiler.setup(VM,DEST/'profiler/86Box.exe');sys.argv=[sys.argv[0],'v35-NTFS-display-386-run2','1200']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=1200,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-expanded-NTFS-display-DOS')

def suite():
    prep.VM=VM
    for name in ['NT4PERF.DLL','NT4VDM35.EXE','N35TEXT.COM','N35GFX.COM']:prep.put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/'+name,(LAB/name).read_bytes())
    tag=os.environ.get('NT4_VDM_SUITE_TAG','r3');assert tag in ['r3','r4','r5']
    rows=json.loads((OUT/'workload-targets.json').read_text())
    if tag=='r5':
        from arithmetic_lite_v23 import decode_lite
        maps={r['module']:r['base'] for r in json.loads((RUNTIME/'reports/v35-NTFS-display-386-run4/result.json').read_text())['loaded_kernel_modules']};seen={r['pc'] for r in rows}
        payloads=OUT/'loaded-payloads';payloads.mkdir(exist_ok=True);fs=FAT16(VM/'disk-cas-lab.img');ntvdm=fs.content('/WINNT/SYSTEM32/NTVDM.EXE');fs.close();(payloads/'ntvdm.exe').write_bytes(ntvdm)
        for module in ['vga.sys','videoprt.sys','ntvdm.exe']:
            raw=ntvdm if module=='ntvdm.exe' else (ROOT/'maxperf-v30/revision2/profile386/full'/module).read_bytes();p,d,protected,reach=decode_lite(raw);base=p.OPTIONAL_HEADER.ImageBase if module=='ntvdm.exe' else maps[module];image=profiler.rebased(p,base)
            roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder}
            for at,(_,mn,args) in d.ins.items():
                if mn=='call':
                    try:roots.add(int(args,16))
                    except ValueError:pass
            for at in sorted(roots & reach)[:180 if module=='ntvdm.exe' else 500]:
                if base+at in seen:continue
                seen.add(base+at);rows.append(dict(module=module,rva=at,pc=base+at,base=base,cr3=0,kind='function-entry',expected=image[at:at+32].hex(),expected_size=32,source_sha256=core.sha(raw),kernel_global=module!='ntvdm.exe',preferred_window_matches=True,rooted_function_entry=True,requires_live_mapping_binding=module=='ntvdm.exe'))
        assert len(rows)<=4096
    cfg=profiler.config(OUT/('workload-targets-'+tag+'.txt'),rows)
    os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');profiler.RUNTIME=RUNTIME
    launch=profiler.setup(VM,DEST/'profiler/86Box.exe');sys.argv=[sys.argv[0],'v35-NTFS-display-386-run'+tag[1:],'1200']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=1200,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-NTVDM-text-graphics-transitions')

if __name__=='__main__':{'build':build,'prepare':prepare,'run':run,'retry':retry,'suite':suite}[sys.argv[1]]()
