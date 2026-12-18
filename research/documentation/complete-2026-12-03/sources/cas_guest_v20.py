"""Guest SEH/COW tests in a disposable WINLOGON; no UI input or live writes."""
from cas_syscall_lab import ROOT,BASE,sha,pefile,Image,assemble,struct,json
from inspect_installed_boot import FAT16
OUT=ROOT/'kernel-386-v20';BENCH=ROOT/'cas-tests-v20'

def main():
    BENCH.mkdir(exist_ok=True)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v19.img');source=fs.content('/WINNT/SYSTEM32/WINLOGON.EXE');nt=pefile.PE(data=fs.content('/WINNT/SYSTEM32/NTDLL.DLL'));fs.close()
    ex={s.name.decode():s.address for s in nt.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    names={'alloc':('NtAllocateVirtualMemory',24),'protect':('NtProtectVirtualMemory',20),'section':('NtCreateSection',28),
           'mapview':('NtMapViewOfSection',40),'unmap':('NtUnmapViewOfSection',8),'close':('NtClose',4),
           'lockvm':('NtLockVirtualMemory',16),'freevm':('NtFreeVirtualMemory',16),
           'waitthread':('NtWaitForSingleObject',12),'termthread':('NtTerminateThread',8)}
    stubs=[];ids={}
    for label,(name,argc) in names.items():
        b=nt.get_data(ex[name],5);assert b[0]==0xb8;n=int.from_bytes(b[1:5],'little');ids[name]=n
        stubs.append(f'{label}: mov eax,{n}; lea edx,[esp+4]; int 0x2e; ret {argc};')
    im=Image(source,nonpaged=False);p=im.pe;original=p.OPTIONAL_HEADER.AddressOfEntryPoint
    state=im.alloc(bytes(8192),4096);entry=im.reserve(0,16)
    # State: marker/errors/test count, allocation variables, section/view data,
    # COW observations at +0x100; SEH records at +0x400, stride 0x140.
    a=f'''pushfd; pushad; call benchpc; benchpc: pop esi; sub esi,benchpc;
    lea edi,[esi+{state}]; mov dword ptr [edi],0x20ca5001;
    mov [edi+0x20],edi; mov dword ptr [edi+0x24],8192;
    push 1; lea eax,[edi+0x24]; push eax; lea eax,[edi+0x20]; push eax; push -1; call lockvm;
    mov [edi+0x28],eax;
    mov dword ptr [edi+0x30],0; mov dword ptr [edi+0x34],8192;
    push 4; push 0x3000; lea eax,[edi+0x34]; push eax; push 0; lea eax,[edi+0x30]; push eax; push -1; call alloc;
    test eax,eax; js setupbad;
    mov ebx,[edi+0x30]; mov dword ptr [ebx],0x12345678; mov dword ptr [ebx+4096],0x87654321;
    xor ebp,ebp;
    mov eax,0; call faultcase;
    mov eax,0x10; call faultcase;
    mov eax,0x7fff0000; call faultcase;
    mov eax,0x80000000; call faultcase;
    mov eax,0xfffffffe; call faultcase;
    /* First page becomes PAGE_READONLY. Test match and mismatch. */
    mov eax,ebx; mov [edi+0x40],eax; mov dword ptr [edi+0x44],4096;
    lea eax,[edi+0x48]; push eax; push 2; lea eax,[edi+0x44]; push eax; lea eax,[edi+0x40]; push eax; push -1; call protect;
    test eax,eax; js setupbad; mov eax,ebx; call faultcase;
    mov dword ptr [edi+0x3c],1; mov eax,ebx; call faultcase; mov dword ptr [edi+0x3c],0;
    /* Restore first, deny second. DWORD straddles the boundary. */
    lea eax,[edi+0x48]; push eax; push 4; lea eax,[edi+0x44]; push eax; lea eax,[edi+0x40]; push eax; push -1; call protect;
    lea eax,[ebx+4096]; mov [edi+0x40],eax;
    lea eax,[edi+0x48]; push eax; push 1; lea eax,[edi+0x44]; push eax; lea eax,[edi+0x40]; push eax; push -1; call protect;
    test eax,eax; js setupbad; lea eax,[ebx+4095]; call faultcase;
    /* Guard-page notification must remain a first-chance user exception. */
    lea eax,[edi+0x48]; push eax; push 0x104; lea eax,[edi+0x44]; push eax; lea eax,[edi+0x40]; push eax; push -1; call protect;
    test eax,eax; js setupbad; lea eax,[ebx+4096]; call faultcase;
    /* A user handler repairs protection and retries the original instruction. */
    mov [edi+0x40],ebx;
    lea eax,[edi+0x48]; push eax; push 2; lea eax,[edi+0x44]; push eax; lea eax,[edi+0x40]; push eax; push -1; call protect;
    mov dword ptr [edi+0x3c],2; mov eax,ebx; call faultcase; mov dword ptr [edi+0x3c],0;
    mov [edi+8],ebp;
    /* A separate untouched demand-zero allocation crosses two pages. */
    mov dword ptr [edi+0x50],0; mov dword ptr [edi+0x54],8192;
    push 4; push 0x3000; lea eax,[edi+0x54]; push eax; push 0; lea eax,[edi+0x50]; push eax; push -1; call alloc;
    test eax,eax; js setupbad; mov eax,[edi+0x50]; add eax,4095;
    push 0; push 0x11223344; push eax; mov eax,0x77f0514c; call eax;
    mov [edi+0x100],eax; mov eax,[edi+0x50]; mov eax,[eax+4095]; mov [edi+0x104],eax;
    /* Pagefile section, source RW view and fresh PAGE_WRITECOPY aliases. */
    mov dword ptr [edi+0x60],8192; mov dword ptr [edi+0x64],0;
    push 0; push 0x8000000; push 4; lea eax,[edi+0x60]; push eax; push 0; push 0xf001f; lea eax,[edi+0x68]; push eax; call section;
    test eax,eax; js setupbad;
    lea edx,[edi+0x70]; mov ecx,4; call map;
    test eax,eax; js setupbad; mov eax,[edi+0x70]; mov dword ptr [eax],7; mov dword ptr [eax+4095],0x12345678;
    /* Success on untouched COW alias: source must stay 7. */
    lea edx,[edi+0x74]; mov ecx,8; call map; test eax,eax; js setupbad;
    push 7; push 9; push dword ptr [edi+0x74]; mov eax,0x77f0514c; call eax;
    mov [edi+0x108],eax; mov eax,[edi+0x74]; mov eax,[eax]; mov [edi+0x10c],eax;
    mov eax,[edi+0x70]; mov eax,[eax]; mov [edi+0x110],eax;
    /* Failure on another untouched COW alias. It must still privatize. */
    lea edx,[edi+0x78]; mov ecx,8; call map; test eax,eax; js setupbad;
    push 6; push 11; push dword ptr [edi+0x78]; mov eax,0x77f0514c; call eax; mov [edi+0x114],eax;
    mov eax,[edi+0x70]; mov dword ptr [eax],13;
    mov eax,[edi+0x78]; mov eax,[eax]; mov [edi+0x118],eax;
    /* Cross-page COW success; neither source page may change. */
    lea edx,[edi+0x7c]; mov ecx,8; call map; test eax,eax; js setupbad;
    mov eax,[edi+0x7c]; add eax,4095; push 0x12345678; push 0x89abcdef; push eax; mov eax,0x77f0514c; call eax;
    mov [edi+0x11c],eax; mov eax,[edi+0x7c]; mov eax,[eax+4095]; mov [edi+0x120],eax;
    mov eax,[edi+0x70]; mov eax,[eax+4095]; mov [edi+0x124],eax;
    /* Clean up all views and owned section handle, never shared data. */
    mov ebp,0x70;
    unmaps: push dword ptr [edi+ebp]; push -1; call unmap; add ebp,4; cmp ebp,0x80; jb unmaps;
    push dword ptr [edi+0x68]; call close;
    /* Real second thread replaces A by B after the caller observed A. */
    mov dword ptr [edi+0x140],0x11111111; mov eax,[edi+0x140]; mov [edi+0x144],eax;
    lea eax,[edi+0x14c]; push eax; lea eax,[edi+0x148]; push eax; push edi;
    lea eax,[esi+writer]; push eax; push 0; push 0; push 0; push 0; push 0; push -1;
    mov eax,{0x77f60000+ex['RtlCreateUserThread']}; call eax; mov [edi+0x160],eax;
    test eax,eax; js setupbad;
    push 0; push 0; push dword ptr [edi+0x148]; call waitthread; mov [edi+0x164],eax;
    test eax,eax; js setupbad;
    push dword ptr [edi+0x144]; push 0; lea eax,[edi+0x140]; push eax; mov eax,0x77f0514c; call eax;
    mov [edi+0x158],eax; mov eax,[edi+0x140]; mov [edi+0x15c],eax;
    push dword ptr [edi+0x148]; call close;
    mov dword ptr [edi],0x20ca600d; jmp finished;
    setupbad: mov [edi+4],eax; mov dword ptr [edi],0x20cadead;
    finished: popad; popfd; jmp {original};
    map: push ecx; push edx; mov dword ptr [edx],0;
    push ecx; push 0; push 1; lea eax,[edi+0x80]; mov dword ptr [eax],8192; push eax;
    push 0; push 0; push 0; push edx; push -1; push dword ptr [edi+0x68]; call mapview;
    pop edx; pop ecx; ret;
    faultcase: mov [edi+0x38],eax;
    lea edx,[esi+handler]; push edx; push dword ptr fs:[0]; mov fs:[0],esp;
    mov eax,esp; sub eax,16; mov [edi+0x84],eax;
    mov eax,ebp; imul eax,eax,0x140; lea eax,[edi+eax+0x400]; mov [edi+0x88],eax;
    push 0x12345678; cmp dword ptr [edi+0x3c],0; je equalcase;
    add dword ptr [esp],1;
    equalcase: push 0x55555555; push dword ptr [edi+0x38]; push 0x246; popfd;
    mov eax,0x77f0514c; call eax;
    /* Unexpected normal return: still restore SEH and record it. */
    cmp dword ptr [edi+0x3c],2; jne unexpected;
    mov [edi+0x128],eax; mov eax,[edi+0x38]; mov eax,[eax]; mov [edi+0x12c],eax; jmp recovered;
    unexpected: or dword ptr [edi+0xc],1;
    recovered: pop dword ptr fs:[0]; add esp,4; inc ebp; ret;
    handler: pushad; call hp; hp: pop esi; sub esi,hp;
    lea ebx,[esi+{state}]; mov edi,[ebx+0x88]; mov esi,[esp+36]; mov ecx,20; cld; rep movsd dword ptr es:[edi],dword ptr [esi];
    mov esi,[esp+44]; mov ecx,51; rep movsd dword ptr es:[edi],dword ptr [esi];
    cmp dword ptr [ebx+0x3c],2; je repair;
    mov eax,[esp+44]; mov edx,[ebx+0x84]; add edx,16; mov [eax+0xc4],edx;
    call recoverpc; recoverpc: pop edx; sub edx,recoverpc; add edx,recovered; mov [eax+0xb8],edx;
    jmp handlerdone;
    repair: lea eax,[ebx+0x48]; push eax; push 4; lea eax,[ebx+0x44]; push eax; lea eax,[ebx+0x40]; push eax; push -1; call protect;
    test eax,eax; jz handlerdone; mov [ebx+4],eax;
    handlerdone: popad; xor eax,eax; ret;
    writer: mov eax,[esp+4]; mov dword ptr [eax+0x140],0x22222222;
    push 0; push -2; call termthread; int3;
    '''+'\n'.join(stubs)
    import re
    a=re.sub(r'/\*.*?\*/','',a,flags=re.S)
    try:code=assemble(a,entry)
    except Exception as e:
        (BENCH/'failed-assembly.txt').write_text(a);print('ASM',e.get_asm_count());raise
    assert im.alloc(code,1)==entry
    struct.pack_into('<I',im.data,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),entry)
    output=im.finish();(BENCH/'winlogon.exe').write_bytes(output)
    m=dict(source_sha256=sha(source),output_sha256=sha(output),entry_rva=entry,state_rva=state,original_entry_rva=original,
           state_size=8192,exception_records=10,record_offset=0x400,record_stride=0x140,syscall_ids=ids,asm=a)
    (BENCH/'guest-tests.json').write_text(json.dumps(m,indent=2)+'\n');print('Guest SEH/COW harness built',len(output))
if __name__=='__main__':main()
