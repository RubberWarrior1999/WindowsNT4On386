"""Disposable GDI worker and WIN32K counters. Never used in the ISO."""
from cas_folds_v22 import *
from inspect_installed_boot import FAT16


def counters(variant):
    meta=json.loads((OUT/('win32k-'+variant+'.json')).read_text())
    source=(OUT/('win32k-'+variant+'.sys')).read_bytes();image=Image(source)
    table=image.reserve(64,16);wrapper=image.reserve(0,16)
    lines=[f'pushfd; push eax; push edx; call dp; dp: pop edx; sub edx,dp; mov eax,[esp+12]; sub eax,edx;']
    for n,site in enumerate(CALLS):lines.append(f'cmp eax,{site+5}; jne next{n}; lock inc dword ptr [edx+{table+n*4}]; jmp counted; next{n}:')
    lines.append(f'counted: pop edx; pop eax; popfd; jmp {meta["stub_rva"]};')
    code=core.assemble('\n'.join(lines),wrapper);assert image.alloc(code,1)==wrapper
    for site in CALLS:image.data[site:site+5]=core.relative(0xe8,site,wrapper)
    at=meta['bts_rva'];p=image.pe;old=p.get_data(at,5);assert old==bytes.fromhex('f00fba2f0f')
    probe=image.reserve(0,16)
    a=f'''pushfd; push eax; call bcount_pc; bcount_pc: pop eax; sub eax,bcount_pc;
    lock inc dword ptr [eax+{table+48}]; pop eax; popfd;
    .byte {','.join(str(x) for x in old)}; jmp {at+5};'''
    code=core.assemble(a,probe);image.alloc(code,1);image.data[at:at+5]=core.relative(0xe9,at,probe)
    data=image.finish();lab=OUT/'guest-lab';lab.mkdir(exist_ok=True)
    (lab/('win32k-'+variant+'.sys')).write_bytes(data)
    result=dict(variant=variant,counters_rva=table,bts_counter_rva=table+48,wrapper_rva=wrapper,
        output_sha256=core.sha(data),diagnostic_only=True,production_source_sha256=meta['output_sha256'])
    (lab/('win32k-'+variant+'.json')).write_text(json.dumps(result,indent=2)+'\n')


def worker():
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');source=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE')
    nt=pefile.PE(data=fs.content('/WINNT/SYSTEM32/NTDLL.DLL'));gdi=pefile.PE(data=fs.content('/WINNT/SYSTEM32/GDI32.DLL'));fs.close()
    exported={s.name.decode() for s in gdi.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    names=['CreateCompatibleDC','CreateBitmap','CreateSolidBrush','CreatePen','SelectObject','PatBlt','GetPixel','GetObjectType','DeleteObject','DeleteDC','GetStockObject']
    assert set(names)<=exported
    image=Image(source,nonpaged=False);p=image.pe;entry_old=p.OPTIONAL_HEADER.AddressOfEntryPoint
    slots={x.name.decode():x.address-image.base for d in p.DIRECTORY_ENTRY_IMPORT for x in d.imports if x.name}
    nt_ex={s.name.decode():s.address for s in nt.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    lockid=int.from_bytes(nt.get_data(nt_ex['NtLockVirtualMemory']+1,4),'little')
    state=image.reserve(4096,4096);module=image.alloc(b'GDI32.dll\0',1)
    strings={name:image.alloc(name.encode()+b'\0',1) for name in names};entry=image.reserve(0,16)
    header=f'''pushfd; pushad; call ep; ep: pop ebx; sub ebx,ep;
    lea edi,[ebx+{state}]; mov dword ptr [edi],0x22cd1001;
    mov [edi+0x20],edi; mov dword ptr [edi+0x24],4096;
    push 1; lea eax,[edi+0x24]; push eax; lea eax,[edi+0x20]; push eax; push -1; call lockvm;
    mov [edi+0x28],eax;
    lea eax,[ebx+{module}]; push eax; call dword ptr [ebx+{slots['GetModuleHandleA']}];
    test eax,eax; jz setupbad; mov esi,eax;'''
    resolve=[]
    for n,name in enumerate(names):
        resolve.append(f'lea eax,[ebx+{strings[name]}]; push eax; push esi; call dword ptr [ebx+{slots["GetProcAddress"]}]; test eax,eax; jz setupbad; mov [edi+{0x100+n*4}],eax;')
    spawn=[]
    for n in range(2):
        spawn.append(f'''lea eax,[edi+{0x40+n*4}]; push eax; push 0; lea eax,[edi+{0x400+n*0x100}]; push eax;
        lea eax,[ebx+work]; push eax; push 0; push 0; call dword ptr [ebx+{slots['CreateThread']}];
        test eax,eax; jz setupbad; push eax; call dword ptr [ebx+{slots['CloseHandle']}];''')
    def call(name):return f'call dword ptr [esi+{0x100+names.index(name)*4}];'
    w=f'''mov dword ptr [edi],0x22cd1002; jmp resume;
    setupbad: mov [edi+4],eax; mov dword ptr [edi],0x22cdbad0;
    resume: popad; popfd; jmp {entry_old};
    lockvm: mov eax,{lockid}; lea edx,[esp+4]; int 0x2e; ret 16;
    work: push ebp; mov ebp,esp; push ebx; push esi; push edi;
    call wp; wp: pop ebx; sub ebx,wp; lea esi,[ebx+{state}]; mov edi,[ebp+8];
    mov dword ptr [edi],1; push 5000; call dword ptr [ebx+{slots['Sleep']}];
    mov dword ptr [edi],2;
    cycle:
    mov dword ptr [edi+4],1; push 0; {call('CreateCompatibleDC')} test eax,eax; jz bad; mov [edi+0x10],eax;
    mov dword ptr [edi+4],2; push 0; push 1; push 1; push 16; push 16; {call('CreateBitmap')} test eax,eax; jz bad; mov [edi+0x14],eax;
    push eax; {call('GetObjectType')} cmp eax,7; jne bad;
    push dword ptr [edi+0x14]; push dword ptr [edi+0x10]; {call('SelectObject')} test eax,eax; jz bad; mov [edi+0x18],eax;
    mov dword ptr [edi+4],3; push 0xffffff; {call('CreateSolidBrush')} test eax,eax; jz bad; mov [edi+0x1c],eax;
    push eax; {call('GetObjectType')} cmp eax,2; jne bad;
    push dword ptr [edi+0x1c]; push dword ptr [edi+0x10]; {call('SelectObject')} test eax,eax; jz bad; mov [edi+0x20],eax;
    mov dword ptr [edi+4],4; push 0; push 1; push 0; {call('CreatePen')} test eax,eax; jz bad; mov [edi+0x24],eax;
    push eax; {call('GetObjectType')} cmp eax,1; jne bad;
    push dword ptr [edi+0x24]; push dword ptr [edi+0x10]; {call('SelectObject')} test eax,eax; jz bad; mov [edi+0x28],eax;
    mov dword ptr [edi+4],5; push 11; {call('GetStockObject')} test eax,eax; jz bad;
    push eax; push dword ptr [edi+0x10]; {call('SelectObject')} test eax,eax; jz bad; mov [edi+0x2c],eax;
    mov dword ptr [edi+4],6; push 0xf00021; push 16; push 16; push 0; push 0; push dword ptr [edi+0x10]; {call('PatBlt')} test eax,eax; jz bad;
    push 0; push 0; push dword ptr [edi+0x10]; {call('GetPixel')} cmp eax,0xffffff; jne bad;
    mov dword ptr [edi+4],7; push 0x42; push 16; push 16; push 0; push 0; push dword ptr [edi+0x10]; {call('PatBlt')} test eax,eax; jz bad;
    push 0; push 0; push dword ptr [edi+0x10]; {call('GetPixel')} test eax,eax; jne bad;
    mov dword ptr [edi+4],8;
    push dword ptr [edi+0x2c]; push dword ptr [edi+0x10]; {call('SelectObject')}
    push dword ptr [edi+0x28]; push dword ptr [edi+0x10]; {call('SelectObject')}
    push dword ptr [edi+0x20]; push dword ptr [edi+0x10]; {call('SelectObject')}
    push dword ptr [edi+0x18]; push dword ptr [edi+0x10]; {call('SelectObject')}
    push dword ptr [edi+0x24]; {call('DeleteObject')} test eax,eax; jz bad;
    push dword ptr [edi+0x1c]; {call('DeleteObject')} test eax,eax; jz bad;
    push dword ptr [edi+0x14]; {call('DeleteObject')} test eax,eax; jz bad;
    push dword ptr [edi+0x10]; {call('DeleteDC')} test eax,eax; jz bad;
    inc dword ptr [edi+8]; push 0; call dword ptr [ebx+{slots['Sleep']}]; cmp dword ptr [edi+8],64; jb cycle;
    mov dword ptr [edi],0x22cdd00d; jmp exit;
    bad: mov [edi+0xc],eax; mov dword ptr [edi],0x22cdbad0;
    exit: pop edi; pop esi; pop ebx; mov esp,ebp; pop ebp; xor eax,eax; ret 4;'''
    asm=header+'\n'+'\n'.join(resolve+spawn)+'\n'+w
    code=core.assemble(asm,entry);image.alloc(code,1)
    struct.pack_into('<I',image.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    output=image.finish();lab=OUT/'guest-lab';lab.mkdir(exist_ok=True);(lab/'winlogon.exe').write_bytes(output)
    metadata=dict(source_sha256=core.sha(source),output_sha256=core.sha(output),state_rva=state,
        entry_rva=entry,original_entry_rva=entry_old,threads=2,cycles_per_thread=64,
        api_names=names,asm=asm,diagnostic_only=True,no_visible_windows_created=True)
    (lab/'gdi-worker.json').write_text(json.dumps(metadata,indent=2)+'\n')


if __name__=='__main__':
    for variant in ['up','mp']:counters(variant)
    worker();print('Disposable GDI workers and per-site WIN32K counters built; ISO payloads unchanged',flush=True)
