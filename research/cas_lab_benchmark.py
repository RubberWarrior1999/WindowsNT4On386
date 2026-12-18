"""Isolated WINLOGON entry benchmark, after KERNEL32 process initialization."""
from cas_syscall_lab import *
N=20000 if QUIET else 4000
def main():
    from inspect_installed_boot import FAT16
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');data=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE');fs.close()
    m=json.loads((OUT/'cas-study.json').read_text());im=Image(data,nonpaged=False)
    p=im.pe;original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint
    state=im.alloc(bytes(256),16);entry=im.reserve(0,16)
    # All addresses are PIC except KERNEL32, fixed by this NT4 build's layout.
    old=0x77f00000+m['user']['native_gateway_rva'];new=0x77f0514c
    asm=f'''pushfd; pushad; call benchpc; benchpc: pop esi; sub esi,benchpc;
    lea edi,[esi+{state}]; mov dword ptr [edi+40],0;
    lea eax,[edi+16]; push eax; lea eax,[edi+8]; push eax; call qpc;
    mov eax,[edi+16]; mov edx,[edi+20]; mov ecx,5; call log;
    mov eax,{old}; mov [edi+32],eax; mov ebx,32; call loopcas;
    mov eax,{new}; mov [edi+32],eax; mov ebx,32; call loopcas;
    xor eax,eax; xor edx,edx; mov ecx,4; call log;
    mov dword ptr [edi+36],0;
    phase: mov ecx,[edi+36]; test ecx,1; jz oldpath;
    mov dword ptr [edi+32],{new}; jmp measure;
    oldpath: mov dword ptr [edi+32],{old};
    measure: push 0; lea eax,[edi+8]; push eax; call qpc;
    mov ebx,{N}; call loopcas;
    push 0; lea eax,[edi+24]; push eax; call qpc;
    mov eax,[edi+24]; mov edx,[edi+28]; sub eax,[edi+8]; sbb edx,[edi+12];
    mov ecx,[edi+36]; call log;
    inc dword ptr [edi+36]; cmp dword ptr [edi+36],4; jb phase;
    /* Ordinary public query must retain original behavior. */
    lea eax,[edi+48]; push eax; push 44; lea eax,[edi+64]; push eax; push 0; call qsi;
    test eax,eax; jz publicok; or dword ptr [edi+40],1;
    publicok:
    /* Two committed demand-zero pages, operand straddles the boundary. */
    mov dword ptr [edi+52],0; mov dword ptr [edi+56],8192;
    push 4; push 0x3000; lea eax,[edi+56]; push eax; push 0; lea eax,[edi+52]; push eax; push -1; call alloc;
    test eax,eax; js allocbad;
    mov eax,[edi+52]; add eax,4095; push 0; push 0x11223344; push eax; mov eax,{new}; call eax;
    test eax,eax; jne allocbad; mov eax,[edi+52]; cmp dword ptr [eax+4095],0x11223344; je pagingok;
    allocbad: or dword ptr [edi+40],2;
    pagingok:
    /* Invalid pointer protocol tested directly; no uncaught process exception. */
    cmp byte ptr [0x77f00000+{m['user']['cache_rva']}],1; jne invaliddone;
    push 0; push 1; push 0; push {MAGIC}; stc; call qsi;
    jnc invalidbad; cmp eax,0xc0000005; je invaliddone;
    invalidbad: or dword ptr [edi+40],4;
    invaliddone: mov eax,[edi+40]; mov edx,[edi+48]; mov ecx,6; call log;
    mov eax,0xcace600d; mov edx,{N}; mov ecx,7; call log;
    popad; popfd; jmp {original_entry};
    loopcas: mov dword ptr [edi],0;
    cmp dword ptr [edi+36],2; jb successargs;
    mov dword ptr [edi],3; push 7; push 9; jmp docas;
    successargs: push 0; push 1;
    docas: push edi; call dword ptr [edi+32];
    cmp dword ptr [edi+36],2; jb checksuccess;
    cmp eax,3; jne semanticbad; cmp dword ptr [edi],3; je iterok; jmp semanticbad;
    checksuccess: test eax,eax; jne semanticbad; cmp dword ptr [edi],1; je iterok;
    semanticbad: or dword ptr [edi+40],8;
    iterok: dec ebx; jnz loopcas; ret;
    log: push 0; push edx; push eax; add ecx,{LOG}; push ecx; call qsi; ret;
    qsi: mov eax,0x7c; lea edx,[esp+4]; int 0x2e; ret 16;
    qpc: mov eax,0x76; lea edx,[esp+4]; int 0x2e; ret 8;
    alloc: mov eax,0x0a; lea edx,[esp+4]; int 0x2e; ret 24;'''
    # NtAllocateVirtualMemory is verified below against the actual guest stub.
    from inspect_installed_boot import FAT16
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');nt=pefile.PE(data=fs.content('/WINNT/SYSTEM32/NTDLL.DLL'));fs.close()
    syms={s.name:s.address for s in nt.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    for name,number in [(b'NtQuerySystemInformation',0x7c),(b'NtQueryPerformanceCounter',0x76),(b'NtAllocateVirtualMemory',0x0a)]:
        b=nt.get_data(syms[name],5);assert b[0]==0xb8 and int.from_bytes(b[1:],'little')==number,(name,b.hex())
    import re
    asm=re.sub(r'/\*.*?\*/','',asm,flags=re.S)
    try:code=assemble(asm,entry)
    except Exception as e:
        print('Assembler statement',e.get_asm_count(),repr(asm.replace('\n',' ').split(';')[max(0,e.get_asm_count()-2):e.get_asm_count()+3]));raise
    assert im.alloc(code,1)==entry
    # One absolute CPU-cache reference in the fixed KERNEL32 mapping is intentional.
    struct.pack_into('<I',im.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    output=im.finish();(OUT/'user/winlogon.exe').write_bytes(output)
    shutil.copyfile(BASE/'user/csrsrv.dll',OUT/'user/csrsrv.dll')
    report=dict(prototype_only=True,iterations_per_phase=N,entry_rva=entry,original_entry_rva=original_entry,state_rva=state,asm=asm,
                source_sha256=sha(data),output_sha256=sha(output),phases=['old-success','helper-success','old-failed-comparison','helper-failed-comparison'],
                startup_bytes_unchanged=True,benchmark_host='WINLOGON.EXE, after KERNEL32 initialization',ntdll_syscall_ids_verified=True)
    (OUT/'benchmark.json').write_text(json.dumps(report,indent=2)+'\n');print('Invisible guest benchmark built',len(output))
if __name__=='__main__':main()
