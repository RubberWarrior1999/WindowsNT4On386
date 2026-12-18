"""Research-only same-page resident-RW CAS gate; active v20 is never changed."""
from kernel_cas_v20 import ROOT,OUT as RELEASE,Image,assemble,relative,sha,pefile,struct,json
import shutil
STUDY=ROOT/'cas-fast-v20';MAGIC=0x386ca500
def main():
    STUDY.mkdir(exist_ok=True);(STUDY/'user').mkdir(exist_ok=True)
    data=(RELEASE/'ntoskrnl.exe').read_bytes();im=Image(data);p=im.pe
    old=json.loads((RELEASE/'cas.json').read_text());k=old['kernel'];ex={s.name.decode():s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
    at=im.reserve(0,16)
    asm=f'''pushfd; cmp dword ptr [esp+8],{MAGIC}; jne public;
    push eax; push ecx; push edx; push ebx;
    mov eax,fs:[0x124]; cmp byte ptr [eax+0x137],1; jne native;
    mov edx,[eax+0x128]; cmp edx,ebp; jne native;
    cmp word ptr [ebp+0x6c],0x1b; jne native;
    test dword ptr [ebp+0x70],0x20000; jnz native;
    call pc; pc: pop ebx; sub ebx,pc;
    cmp byte ptr [ebx+{ex['KeNumberProcessors']}],1; jne native;
    cmp byte ptr [ebx+{k['stats_rva']+16}],1; je admitted; ja native;
    call {k['cpu_helper_rva']}; test eax,eax; jz denied;
    mov byte ptr [ebx+{k['stats_rva']+16}],1; jmp admitted;
    denied: mov byte ptr [ebx+{k['stats_rva']+16}],2; jmp native;
    admitted: cli; cmp byte ptr fs:[0x24],0; jne slow;
    mov ecx,[esp+28]; cmp ecx,0x10000; jb slow;
    mov eax,ecx; add eax,3; jc slow;
    cmp eax,[ebx+{ex['MmUserProbeAddress']}]; jae slow;
    xor eax,ecx; test eax,0xfffff000; jnz slow;
    mov eax,ecx; shr eax,22; mov edx,[eax*4+0xc0300000];
    and edx,0x87; cmp edx,7; jne slow;
    mov eax,ecx; shr eax,10; and eax,0x3ffffc; mov edx,[eax+0xc0000000];
    mov eax,edx; and eax,7; cmp eax,7; jne slow;
    and edx,0xfffff000; sub edx,0x100000; cmp edx,0x1f00000; jb commit;
    add edx,0x100000; cmp edx,0xa0000; jae slow;
    commit: mov eax,[ecx]; cmp [esp+36],eax; jne unchanged;
    mov edx,[esp+32]; mov [ecx],edx; jmp success;
    unchanged: mov [ecx],eax;
    success: and dword ptr [ebp+0x70],0xfffffffe;
    pop ebx; pop edx; pop ecx; add esp,4; popfd; ret 16;
    slow: pop ebx; pop edx; pop ecx; pop eax; popfd; jmp {k['gate_rva']};
    native: pop ebx; pop edx; pop ecx; pop eax;
    public: popfd; .byte 0x64,0xa1,0,0,0,0; jmp 0x588c2;'''
    code=assemble(asm,at);assert im.alloc(code,1)==at
    im.data[0x588bc:0x588c2]=relative(0xe9,0x588bc,at)+b'\x90';output=im.finish();(STUDY/'ntoskrnl.exe').write_bytes(output)
    shutil.copyfile(RELEASE/'user/kernel32.dll',STUDY/'user/kernel32.dll')
    for name in ['ntoskrnl.exe.manifest.json','ntoskrnl.exe.static.json']:
        m=json.loads((RELEASE/name).read_text());m.update(output_sha256=sha(output),output_size=len(output))
        if name.endswith('.manifest.json'):m['relocation_rva']=pefile.PE(data=output).OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress
        (STUDY/name).write_text(json.dumps(m,indent=2)+'\n')
    m=dict(prototype_only=True,installed=False,kernel=k,user=old['user'],fast_rva=at,fast_size=len(code),fast_asm=asm,
        source_kernel_sha256=sha(data),output_kernel_sha256=sha(output),kernel32_sha256=sha((STUDY/'user/kernel32.dll').read_bytes()),
        native_486_user_binary_identical=True,old_complete_gate_rva=k['gate_rva'],
        fast_domain='One admitted 386, PASSIVE, ordinary resident user-RW RAM below 32 MiB, one page, no NMI/DMA writers.',
        rejection='Restores all original registers, kernel flags, caller stack and trap frame before jumping to the complete unchanged v20 gate.')
    (STUDY/'cas.json').write_text(json.dumps(m,indent=2)+'\n');print('Isolated fast CAS prototype',hex(at),len(code),'bytes;',m['output_kernel_sha256'])
if __name__=='__main__':main()
