"""Release CAS bridge. Private errors use native NtRaiseException/CONTEXT."""
from cas_syscall_lab import *
import cas_syscall_lab as lab
OUT=ROOT/'kernel-386-v20'
def kernel():
    # Reuse the measured helper, with an explicit private failure address.
    source=(ROOT/'cas_syscall_lab.py').read_text();start=source.index('def kernel():');end=source.index('\ndef user():',start)
    body=source[start:end]
    body=body.replace('sub esp,16;','sub esp,24;').replace('done: add esp,16;','done: add esp,24;')
    body=body.replace('mov esi,[ebp+12]; mov edi,[ebp]; cli;','mov esi,[ebp+12]; mov [ebp-32],esi; mov dword ptr [ebp-36],0; mov edi,[ebp]; cli;')
    body=body.replace('page: mov eax,ecx;', 'page: mov [ebp-32],ecx; mov eax,ecx;')
    body=body.replace('rights: test edx,2;', 'rights: cmp dword ptr [ebp-36],0; je readable; test edx,2;')
    body=body.replace('retry: mov ecx,esi;', 'retry: mov dword ptr [ebp-40],0; mov ecx,esi;')
    body=body.replace('rights: cmp dword ptr [ebp-36],0; je readable; test edx,2;',
        '''rights: cmp dword ptr [ebp-36],0; jne write_rights;
        test edx,2; jz defer_write; test dword ptr [ebp-28],2; jnz readable;
        defer_write: mov dword ptr [ebp-40],1; jmp readable;
        write_rights: test edx,2;''')
    body=body.replace('mov eax,ecx; xor eax,[ebp-20]; and eax,0xfffff000; jz commit;\n    mov ecx,[ebp-20]; jmp page;',
        'readable: mov eax,ecx; xor eax,[ebp-20]; and eax,0xfffff000; jz pass_done;\n    mov ecx,[ebp-20]; and ecx,0xfffff000; jmp page;\n    pass_done: cmp dword ptr [ebp-36],0; jne commit; cmp dword ptr [ebp-40],0; je commit; mov dword ptr [ebp-36],1; jmp retry;')
    body=body.replace('push 0; push 0; push ecx; push 1; sti;', 'push 0; push 0; push ecx; push dword ptr [ebp-36]; sti;')
    body=body.replace('test eax,eax; js failed; jmp retry;', 'test eax,eax; js failed; mov dword ptr [ebp-36],0; jmp retry;')
    body=body.replace('failed: inc dword ptr [ebx+{stats+12}]; or dword ptr [edi+0x70],1;',
        '''failed: inc dword ptr [ebx+{stats+12}]; mov ecx,[ebp-32]; mov [edi+0x54],ecx;
        and dword ptr [edi+0x70],0xffffffbf; cmp dword ptr [ebp-36],0; je read_error;
        or dword ptr [edi+0x70],0x40; read_error: or dword ptr [edi+0x70],1;''')
    # NtRaiseException intentionally sanitizes RF from supplied user contexts.
    # Restore that hardware-fault bit only for our tagged, validated CAS packet,
    # after native probing/context conversion and before native SEH dispatch.
    body=body.replace('output=image.finish();', '''rf=image.reserve(0,16)
    assert p.get_data(0x1c680,6).hex()=='ff7518ff75e7'
    rfasm=f"""pushfd; push eax; push ecx;
    call rfpc; rfpc: pop eax; sub eax,rfpc;
    cmp byte ptr [eax+{stats+16}],1; jne rf_done;
    mov ecx,[ebp+12]; test dword ptr [ecx],0x40000000; jz rf_done;
    cmp dword ptr [ecx+0xb8],0x77f05159; jne rf_done;
    mov ecx,[ebp+8]; cmp dword ptr [ecx+12],0x77f05159; jne rf_done;
    mov ecx,[ebp+20]; cmp word ptr [ecx+0x6c],0x1b; jne rf_done;
    or dword ptr [ecx+0x70],0x10000;
    rf_done: pop ecx; pop eax; popfd; .byte 0xff,0x75,0x18,0xff,0x75,0xe7; jmp 0x1c686;"""
    rfcode=assemble(rfasm,rf);assert image.alloc(rfcode,1)==rf
    image.data[0x1c680:0x1c686]=relative(0xe9,0x1c680,rf)+b'\\x90'
    output=image.finish();''')
    body=body.replace("'stats_rva':stats,", "'rf_hook_rva':0x1c680,'rf_fix_rva':rf,'rf_fix_size':len(rfcode),'rf_fix_asm':rfasm,'stats_rva':stats,")
    # Production admits only the CAS tag, with ordinary QSI behavior otherwise.
    body=body.replace('cmp eax,{MAGIC}; je validate;\n    sub eax,{LOG}; cmp eax,7; ja native;', 'cmp eax,{MAGIC}; jne native;')
    body=body.replace('cmp dword ptr [esp+40],{MAGIC}; jne logging;', '')
    env=dict(globals(),QUIET=True);exec(compile(body,'cas_syscall_lab.py (v20 bounded helper)','exec'),env)
    k=env['kernel']();k['error_address_channel']='saved user EDI; wrapper preserves public nonvolatile EDI';k['private_logging_class_disabled']=True
    return k

def user():
    data=(BASE/'user/kernel32.dll').read_bytes();p=pefile.PE(data=data)
    old=json.loads((BASE/'user/kernel32.dll.atomic.json').read_text());end,_=prefix_end(p)
    start=max(end,old['initializer_rva']+old['initializer_size'],*(x['stub_rva']+x['stub_size'] for x in old['operations']))
    im=TailImage(data,(start+15)&~15);base=p.OPTIONAL_HEADER.ImageBase;cache=base+old['cache_rva']
    native=im.reserve(0,16);first=p.get_data(0x514c,8);code=first+relative(0xe9,native+8,0x5154);assert im.alloc(code,1)==native
    slots={s.name:s.address for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports if s.name};entry=im.reserve(0,16)
    asm=f'''pushfd;
    select: cmp byte ptr [{cache}],1; je compatible; ja native;
    call {old['initializer_rva']}; jmp select;
    native: popfd; jmp {native};
    compatible: push ebp; mov ebp,esp; push edi;
    push dword ptr [ebp+20]; push dword ptr [ebp+16]; push dword ptr [ebp+12]; push {MAGIC};
    stc; call dword ptr [{slots[b'NtQuerySystemInformation']}]; jc failure;
    mov ecx,[ebp+12]; mov edx,[ebp+16]; cmp [ebp+20],eax;
    mov edi,[ebp-4]; mov esp,ebp; pop ebp; lea esp,[esp+4]; ret 12;
    failure: pushfd; sub esp,0x120;
    mov [esp],eax; mov [esp+0x18],edi;
    mov dword ptr [esp+4],0; mov dword ptr [esp+8],0;
    mov dword ptr [esp+0xc],{base+0x5159}; mov dword ptr [esp+0x10],2;
    cmp eax,0xc0000005; je record_ready; cmp eax,0x80000001; je record_ready;
    cmp eax,0xc00000fd; je record_ready;
    mov [esp+0x1c],eax; mov dword ptr [esp],0xc0000006; mov dword ptr [esp+0x10],3;
    record_ready:
    mov ecx,[esp+0x120]; shr ecx,6; and ecx,1; mov [esp+0x14],ecx;
    lea edi,[esp+0x50]; xor eax,eax; mov ecx,52; cld; rep stosd;
    lea edi,[esp+0x50]; mov dword ptr [edi],0x40010007;
    mov [edi+0xa4],ebx; mov [edi+0xa0],esi;
    mov eax,[ebp-4]; mov [edi+0x9c],eax;
    mov eax,[ebp]; mov [edi+0xb4],eax;
    mov eax,[ebp+12]; mov [edi+0xac],eax;
    mov eax,[ebp+16]; mov [edi+0xa8],eax;
    mov eax,[ebp+20]; mov [edi+0xb0],eax;
    lea eax,[ebp+8]; mov [edi+0xc4],eax;
    mov eax,[ebp+4]; or eax,0x10000; mov [edi+0xc0],eax;
    mov dword ptr [edi+0xb8],{base+0x5159};
    mov word ptr [edi+0xbc],cs; mov word ptr [edi+0xc8],ss;
    mov word ptr [edi+0x98],ds; mov word ptr [edi+0x94],es;
    mov word ptr [edi+0x90],fs; mov word ptr [edi+0x8c],gs;
    mov eax,esp; push 1; push edi; push eax; call raise_exception;
    push eax; call dword ptr [{slots[b'RtlRaiseStatus']}]; int3;
    raise_exception: mov eax,0x84; lea edx,[esp+4]; int 0x2e; ret 12;'''
    code=assemble(asm,entry);assert im.alloc(code,1)==entry
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for i in md.disasm(code,entry):
        for o in i.operands:
            if o.type==X86_OP_MEM and not o.mem.base and not o.mem.index and o.mem.disp&0xffffffff in [cache,slots[b'NtQuerySystemInformation'],slots[b'RtlRaiseStatus']]:im.relocs.add(i.address+i.disp_offset)
            if o.type==X86_OP_IMM and o.imm&0xffffffff==base+0x5159:im.relocs.add(i.address+i.imm_offset)
    im.data[0x514c:0x5154]=relative(0xe9,0x514c,entry)+b'\x90'*3;im.use_cave=False;output=im.finish();q=pefile.PE(data=output)
    assert q.OPTIONAL_HEADER.SizeOfImage==0x60000 and q.get_data(0x5154,11)==p.get_data(0x5154,11)
    (OUT/'user/kernel32.dll').write_bytes(output)
    return dict(source_sha256=sha(data),output_sha256=sha(output),output_size=len(output),entry_rva=entry,entry_size=len(code),entry_asm=asm,
                native_gateway_rva=native,cache_rva=old['cache_rva'],initializer_rva=old['initializer_rva'],old_cmpxchg_rva=0x5159,
                qsi_iat_rva=slots[b'NtQuerySystemInformation']-base,raise_iat_rva=slots[b'RtlRaiseStatus']-base,
                error_contract='NtRaiseException first chance, native original CMPXCHG PC/GPR/stack/flags and memory-fault parameters; guest comparison required')
def main():
    OUT.mkdir(exist_ok=True);(OUT/'user').mkdir(exist_ok=True)
    for p in BASE.iterdir():
        if p.is_file():shutil.copyfile(p,OUT/p.name)
    for p in (BASE/'user').iterdir():
        if p.is_file():shutil.copyfile(p,OUT/'user'/p.name)
    k=kernel();u=user()
    for name,m in [('ntoskrnl.exe',k),('kernel32.dll',u)]:
        folder=OUT if name=='ntoskrnl.exe' else OUT/'user'
        for suffix in ['.manifest.json','.static.json','.atomic.json']:
            path=folder/(name+suffix)
            if path.exists():
                j=json.loads(path.read_text());j.update(output_sha256=m['output_sha256'],output_size=m['output_size'],cas_version='v20')
                if suffix=='.manifest.json':j['relocation_rva']=k['relocation_rva']
                path.write_text(json.dumps(j,indent=2)+'\n')
    (OUT/'cas.json').write_text(json.dumps(dict(version='v20',kernel=k,user=u,native_486_preserved=True,installed=False),indent=2)+'\n')
    print('v20 CAS candidate built',k['output_sha256'],u['output_sha256'])
if __name__=='__main__':main()
