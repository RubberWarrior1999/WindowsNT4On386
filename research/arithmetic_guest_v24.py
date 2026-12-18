"""Disposable NT4 native sampling + QPC arithmetic/GDI benchmark worker."""
from arithmetic_v23 import *
from static_386_pe import Image
from inspect_installed_boot import FAT16
from boot_iso_v21 import summary as base_summary
from verify_runtime_v17 import PresentCapture
import math,re
LAB=ROOT/'optimization-v24/lab'
PROFILE_NAMES=['win32k.sys','vga.dll','vga.sys','videoprt.sys','gdi32.dll','user32.dll','ntdll.dll','ntoskrnl.exe','msvcrt.dll']
APIS=['NtCreateProfile','NtStartProfile','NtStopProfile','NtSetIntervalProfile','NtQueryIntervalProfile','NtQuerySystemInformation','NtQueryPerformanceCounter','NtLockVirtualMemory','RtlAdjustPrivilege']


def build():
    LAB.mkdir(exist_ok=True)
    gm=json.loads((ROOT/'cas-folds-v22/guest-lab/gdi-worker.json').read_text());src=(ROOT/'cas-folds-v22/guest-lab/winlogon.exe').read_bytes()
    image=Image(src,nonpaged=False);p=image.pe
    slots={x.name.decode():x.address-image.base for d in p.DIRECTORY_ENTRY_IMPORT for x in d.imports if x.name}
    poolsize=0x10000;rows=[]
    for n,name in enumerate(PROFILE_NAMES):
        q=pefile.PE(str(OUT/'source'/('up-win32k.sys' if name=='win32k.sys' else name)))
        size=q.OPTIONAL_HEADER.SizeOfImage;bufsize=math.ceil(size/16)*4
        rows.append(dict(name=name,size=size,buffer_offset=poolsize,buffer_size=bufsize,slot=0x1000+n*0x40,kernel=name in PROFILE_NAMES[:4]+['ntoskrnl.exe']))
        poolsize=(poolsize+bufsize+4095)&~4095
    extra=['CreateDIBSection','TextOutA','Rectangle','Ellipse','BitBlt','StretchBlt']
    state=image.reserve(poolsize,4096);names={x:image.alloc(x.encode()+b'\0',1) for x in APIS+PROFILE_NAMES+['NTDLL.DLL']+extra}
    bmi=image.alloc(struct.pack('<IiiHHIIIIII',40,16,16,1,24,0,16*16*3,0,0,0,0),4)
    text=image.alloc(b'NT4 386 arithmetic\0',1)
    entry=image.reserve(0,16)
    a=gm['asm'];header=a[:a.index('lea eax,[edi+64]')]
    header=header.replace(str(gm['state_rva']),str(state)).replace('mov dword ptr [edi+0x24],4096;',f'mov dword ptr [edi+0x24],{poolsize};')
    header+=f'''lea eax,[ebx+{names['gdi32.dll']}]; push eax; call dword ptr [ebx+{slots['GetModuleHandleA']}]; mov esi,eax;'''
    for n,name in enumerate(extra):
        header+=f'''lea eax,[ebx+{names[name]}]; push eax; push esi; call dword ptr [ebx+{slots['GetProcAddress']}]; test eax,eax; jz setupbad; mov [edi+{0x180+n*4}],eax;'''
    # Resolve profile APIs against this actual NT4 NTDLL, never host headers/syscall guesses.
    resolve=f'''lea eax,[ebx+{names['NTDLL.DLL']}]; push eax; call dword ptr [ebx+{slots['GetModuleHandleA']}]; mov esi,eax;'''
    for n,api in enumerate(APIS):
        resolve+=f'lea eax,[ebx+{names[api]}]; push eax; push esi; call dword ptr [ebx+{slots["GetProcAddress"]}]; test eax,eax; jz setupbad; mov [edi+{0x800+n*4}],eax;'
    setup=f'''lea eax,[edi+0x40]; push eax; push 0; lea eax,[edi+0x400]; push eax;
    lea eax,[ebx+work]; push eax; push 0; push 0; call dword ptr [ebx+{slots['CreateThread']}];
    test eax,eax; jz setupbad; push eax; call dword ptr [ebx+{slots['CloseHandle']}];
    mov dword ptr [edi],0x23a01002; jmp resume;
    setupbad: mov [edi+4],eax; mov dword ptr [edi],0x23a0bad0;
    resume: popad; popfd; jmp {gm['original_entry_rva']};
    lockvm: mov eax,{re.search(r'lockvm: mov eax,(\d+)',a)[1]}; lea edx,[esp+4]; int 0x2e; ret 16;'''
    def api(name):return f'call dword ptr [esi+{0x800+APIS.index(name)*4}];'
    worker=f'''work: push ebp; mov ebp,esp; push ebx; push esi; push edi;
    call wp; wp: pop ebx; sub ebx,wp; lea esi,[ebx+{state}]; mov edi,[ebp+8];
    mov dword ptr [edi],1; push 30000; call dword ptr [ebx+{slots['Sleep']}];
    lea eax,[esi+0x980]; push eax; push 0; push 1; push 11; {api('RtlAdjustPrivilege')} mov [esi+0x900],eax;
    lea eax,[esi+0x984]; push eax; push 0; {api('NtQueryIntervalProfile')} mov [esi+0x904],eax;
    push 0; push 10000; {api('NtSetIntervalProfile')} mov [esi+0x908],eax;
    lea eax,[esi+0x988]; push eax; push 0; {api('NtQueryIntervalProfile')} mov [esi+0x90c],eax;
    lea eax,[esi+0x98c]; push eax; push 0x8000; lea eax,[esi+0x2000]; push eax; push 11; {api('NtQuerySystemInformation')} mov [esi+0x910],eax;
    mov dword ptr [edi],2;'''
    for n,row in enumerate(rows):
        name=row['name'];slot=row['slot'];label=f'm{n}';sizer=row['size']
        if row['kernel']:
            worker+=f'''mov ecx,[esi+0x2000]; lea edx,[esi+0x2004];
            {label}_find: test ecx,ecx; jz {label}_missing; push ecx; push edx;
            movzx eax,word ptr [edx+26]; lea edx,[edx+eax+28]; lea ecx,[ebx+{names[name]}];
            {label}_compare: mov al,[edx]; or al,0x20; mov ah,[ecx]; or ah,0x20; cmp al,ah; jne {label}_next;
            cmp byte ptr [ecx],0; je {label}_found; inc ecx; inc edx; jmp {label}_compare;
            {label}_next: pop edx; pop ecx; add edx,284; dec ecx; jmp {label}_find;
            {label}_found: pop edx; pop ecx; mov eax,[edx+8]; jmp {label}_base;
            {label}_missing: xor eax,eax; {label}_base: ;'''
        else:
            worker+=f'''lea eax,[ebx+{names[name]}]; push eax; call dword ptr [ebx+{slots['GetModuleHandleA']}];'''
            if name=='msvcrt.dll':
                assert 'LoadLibraryA' in slots
                worker+=f'''test eax,eax; jnz {label}_base; lea eax,[ebx+{names[name]}]; push eax; call dword ptr [ebx+{slots['LoadLibraryA']}]; {label}_base: ;'''
        worker+=f'''mov [esi+{slot+4}],eax; test eax,eax; jz {label}_done;
        push 1; push 0; push {row['buffer_size']}; lea edx,[esi+{row['buffer_offset']}]; push edx; push 4;
        push {sizer}; push eax; push {0 if row['kernel'] else -1}; lea eax,[esi+{slot}]; push eax;
        {api('NtCreateProfile')} mov [esi+{slot+8}],eax; test eax,eax; js {label}_done;
        push dword ptr [esi+{slot}]; {api('NtStartProfile')} mov [esi+{slot+12}],eax;
        {label}_done: ;'''
    worker+=f'''mov dword ptr [edi+8],0;
    profile_cycle: call gdione; inc dword ptr [edi+8]; cmp dword ptr [edi+8],256; jb profile_cycle;
    mov dword ptr [edi],3;'''
    for row in rows:
        slot=row['slot'];worker+=f'''cmp dword ptr [esi+{slot}],0; je stop{slot}; push dword ptr [esi+{slot}]; {api('NtStopProfile')} mov [esi+{slot+16}],eax;
        push dword ptr [esi+{slot}]; call dword ptr [ebx+{slots['CloseHandle']}]; stop{slot}: ;'''
    worker+=f'''push 0; push dword ptr [esi+0x984]; {api('NtSetIntervalProfile')}
    mov dword ptr [edi],4; mov dword ptr [esi+0x940],0;
    gdi_block: lea eax,[esi+0x9a0]; push eax; lea eax,[esi+0x9b0]; push eax; {api('NtQueryPerformanceCounter')}
    mov dword ptr [edi+8],0;
    gdi_cycle: call gdione; inc dword ptr [edi+8]; cmp dword ptr [edi+8],64; jb gdi_cycle;
    push 0; lea eax,[esi+0x9b8]; push eax; {api('NtQueryPerformanceCounter')}
    mov ecx,[esi+0x940]; shl ecx,3; mov eax,[esi+0x9b8]; mov edx,[esi+0x9bc]; sub eax,[esi+0x9b0]; sbb edx,[esi+0x9b4];
    mov [esi+ecx+0xb00],eax; mov [esi+ecx+0xb04],edx;
    inc dword ptr [esi+0x940]; cmp dword ptr [esi+0x940],8; jb gdi_block;
    mov dword ptr [edi],5; call microbench;
    mov dword ptr [edi],0x23a0d00d; jmp exit;
    bad: mov [edi+0xc],eax; mov dword ptr [edi],0x23a0bad0;
    exit: lea esp,[ebp-12]; pop edi; pop esi; pop ebx; mov esp,ebp; pop ebp; xor eax,eax; ret 4;
    gdione: '''
    body=a[a.index('cycle:\n')+len('cycle:\n'):a.index('inc dword ptr [edi+8];')]
    bitmap_call='push 0; push 1; push 1; push 16; push 16; call dword ptr [esi+260];'
    assert bitmap_call in body
    body=body.replace(bitmap_call,f'''push 0; push 0; lea eax,[edi+0x30]; push eax; push 0; lea eax,[ebx+{bmi}]; push eax; push dword ptr [edi+0x10]; call dword ptr [esi+0x180];''')
    extra_body=f'''push 18; lea eax,[ebx+{text}]; push eax; push 0; push 0; push dword ptr [edi+0x10]; call dword ptr [esi+0x184]; test eax,eax; jz bad;
    push 12; push 12; push 1; push 1; push dword ptr [edi+0x10]; call dword ptr [esi+0x188]; test eax,eax; jz bad;
    push 12; push 12; push 1; push 1; push dword ptr [edi+0x10]; call dword ptr [esi+0x18c]; test eax,eax; jz bad;
    push 0xcc0020; push 0; push 0; push dword ptr [edi+0x10]; push 16; push 16; push 0; push 0; push dword ptr [edi+0x10]; call dword ptr [esi+0x190]; test eax,eax; jz bad;
    push 0xcc0020; push 8; push 8; push 0; push 0; push dword ptr [edi+0x10]; push 16; push 16; push 0; push 0; push dword ptr [edi+0x10]; call dword ptr [esi+0x194]; test eax,eax; jz bad;
    '''
    body=body.replace('mov dword ptr [edi+4],8;',extra_body+'mov dword ptr [edi+4],8;')
    worker+=body+'ret;\n'
    # Register-only matched loops. No profiling while timed. Identical call and
    # loop overhead, 32 operations per iteration, ABBA blocks, fixed inputs.
    micro='microbench: pushad;'
    microcases=[('SHL1_ADD','shl eax,1;','add eax,eax;'),('IMUL3_LEA','imul eax,ecx,3;','lea eax,[ecx+ecx*2];'),('SHIFT_ADD_LEA','shl eax,1; add eax,ebp;','lea eax,[ebp+eax*2];')]
    for ci,(name,old,new) in enumerate(microcases):
        micro+=f'''mov dword ptr [esi+0x944],0;
        micro{ci}_block: mov eax,[esi+0x944]; mov edx,eax; shr edx,1; xor eax,edx; and eax,1; mov [esi+0x948],eax;
        push 0; lea eax,[esi+0x9b0]; push eax; {api('NtQueryPerformanceCounter')}
        mov eax,0x12345678; mov ecx,0x76543210; mov ebp,7; mov edx,10000;
        cmp dword ptr [esi+0x948],0; jne micro{ci}_new;
        micro{ci}_old_loop: {old*32} dec edx; jnz micro{ci}_old_loop; jmp micro{ci}_end;
        micro{ci}_new: {new*32} dec edx; jnz micro{ci}_new;
        micro{ci}_end: mov [esi+0x94c],eax; push 0; lea eax,[esi+0x9b8]; push eax; {api('NtQueryPerformanceCounter')}
        mov ecx,[esi+0x944]; shl ecx,4; mov eax,[esi+0x9b8]; mov edx,[esi+0x9bc]; sub eax,[esi+0x9b0]; sbb edx,[esi+0x9b4];
        mov [esi+ecx+{0xc00+ci*0x100}],eax; mov [esi+ecx+{0xc04+ci*0x100}],edx;
        mov eax,[esi+0x948]; mov [esi+ecx+{0xc08+ci*0x100}],eax; mov eax,[esi+0x94c]; mov [esi+ecx+{0xc0c+ci*0x100}],eax;
        inc dword ptr [esi+0x944]; cmp dword ptr [esi+0x944],16; jb micro{ci}_block;'''
    micro+='popad; ret;'
    asm=header+resolve+setup+worker+micro;code=core.assemble(asm,entry);assert image.alloc(code,1)==entry
    struct.pack_into('<I',image.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    output=image.finish();(LAB/'winlogon.exe').write_bytes(output)
    m=dict(state_rva=state,pool_size=poolsize,entry_rva=entry,source_sha256=core.sha(src),output_sha256=core.sha(output),
           profiles=rows,bucket_shift=4,bucket_bytes=16,profile_gdi_rounds=256,gdi_timed_blocks=8,gdi_rounds_per_block=64,
           micro_cases=[x[0] for x in microcases],micro_iterations=10000,micro_unroll=32,micro_blocks=16,asm=asm,
           extra_apis=extra,bitmap_format='24-bit 16x16 DIB section',diagnostic_only=True,no_visible_windows=True,profiling_disabled_during_timings=True)
    (LAB/'worker.json').write_text(json.dumps(m,indent=2)+'\n');print('Arithmetic/profile worker built',len(output),'pool',poolsize,flush=True)


def summary(data):
    result=base_summary(data)
    if not result.get('kernel_present'):return result
    c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(result['kernel_base'],16)
    gm=json.loads((LAB/'worker.json').read_text())
    try:
        for process in result.get('processes',[]):
            if process['name'].lower()!='winlogon.exe':continue
            ep=int(process['eprocess'],16);cr3=c.val(ep+0x18);peb=c.val(ep+0x18c);base=c.val(peb+8,cr3);at=base+gm['state_rva']
            result['worker_marker']=hex(c.val(at+0x400,cr3));result['worker_stage']=c.val(at+0x404,cr3);result['worker_rounds']=c.val(at+0x408,cr3);result['worker_error']=hex(c.val(at+0x40c,cr3))
            result['native_profile_status']=[hex(x) for x in struct.unpack('<5I',c.read(at+0x900,20,cr3))]
            result['profile_intervals_100ns']=list(struct.unpack('<2I',c.read(at+0x984,8,cr3)))
            profiles=[]
            for row in gm['profiles']:
                values=list(struct.unpack('<5I',c.read(at+row['slot'],20,cr3)));r=dict(name=row['name'],handle=hex(values[0]),base=hex(values[1]),create_status=hex(values[2]),start_status=hex(values[3]),stop_status=hex(values[4]))
                if result['worker_marker']=='0x23a0d00d':
                    try:
                        b=c.read(at+row['buffer_offset'],row['buffer_size'],cr3);counts=list(struct.unpack('<'+'I'*(len(b)//4),b));r.update(samples=sum(counts),buckets=[dict(rva=n*16,count=x) for n,x in enumerate(counts) if x])
                    except ValueError as error:r['buffer_unavailable']=str(error)
                profiles.append(r)
            result['execution_profiles']=profiles
            if result['worker_marker']=='0x23a0d00d':
                result['qpc_frequency']=struct.unpack('<Q',c.read(at+0x9a0,8,cr3))[0]
                result['gdi_qpc_ticks']=list(struct.unpack('<8Q',c.read(at+0xb00,64,cr3)))
                result['microbenchmarks']={name:[dict(zip(['ticks_low','ticks_high','case','checksum'],struct.unpack('<4I',c.read(at+0xc00+ci*0x100+n*16,16,cr3)))) for n in range(16)] for ci,name in enumerate(gm['micro_cases'])}
    except (ValueError,KeyError,struct.error) as error:result['arithmetic_analysis_error']=str(error)
    return result


def boot(kind,label,seconds):
    vm=ROOT/'vm'/('arith-v23-'+kind)
    if kind.endswith('486'):
        import headless_boot_v14 as boot
        folder=ROOT/'reports'/label;assert not folder.exists();folder.mkdir();boot.VM=vm;boot.summary=summary;boot.qemu(folder,int(seconds),'disk-cas-lab.img')
    else:
        import boot_86box_private_v14 as boot
        sys.argv=[sys.argv[0],label,seconds];boot.main(vm_dir=vm,summary_fn=summary,post_logon_seconds=int(seconds),first_capture_seconds=60,stop_when=lambda r:r.get('worker_marker')=='0x23a0d00d')


if __name__=='__main__':
    if len(sys.argv)==1:build()
    else:boot(*sys.argv[1:])
