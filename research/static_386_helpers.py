"""Native-call kernel helpers. No #UD dispatch or synthetic exception return."""
CPU_EXPORT='I386StaticCpuCompatible'
MEM_EXPORT='I386StaticPrepareWrite'

def cpu_asm(m,exports):
    return f'''pushfd; push ebx; push ecx; push edx; push esi;
    cmp byte ptr fs:[0x138],3; jne cpu_no;
    call cpu_pc; cpu_pc: pop ebx; sub ebx,cpu_pc;
    cmp byte ptr [ebx+{exports['KeNumberProcessors']}],1; ja cpu_no;
    call {m['cpu_detector_rva']}; jmp cpu_done;
    cpu_no: xor eax,eax;
    cpu_done: pop esi; pop edx; pop ecx; pop ebx; popfd; ret;'''

def memory_asm(m,exports):
    # Arguments: address, saved PUSHAD context, original EIP, operand width.
    # Present/writable RAM is the fast path. Ordinary read faults page in RAM;
    # existing COW/RO mappings require a native manager request before CLI-held
    # commit. No PTE is modified here, no fake #UD and no IRET is performed.
    mm=m['cow_native_mm_rva'];raise_status=exports['ExRaiseStatus']
    lines=[f'''push ebp; mov ebp,esp; sub esp,0xa0;
    push ebx; push esi; push edi; cld;
    call mem_pc; mem_pc: pop ebx; sub ebx,mem_pc;
    lea edi,[ebp-0x90]; xor eax,eax; mov ecx,32; rep stosd;
    mov esi,[ebp+12]; lea edi,[ebp-0x90];''']
    # PUSHAD offsets -> the native trap-information fields used by NT memory
    # manager diagnostics. This is information for a normal function call,
    # not an exception stack to be returned through NT's exception handler.
    for src,dst in [(28,0x44),(24,0x40),(20,0x3c),(16,0x5c),(8,0x60),(4,0x58),(0,0x54),(32,0x70)]:
        lines.append(f'mov eax,[esi+{src}]; mov [edi+{dst}],eax;')
    lines += [f'''mov eax,[ebp+16]; mov [edi+0x68],eax;
    mov dword ptr [edi+0x6c],8; mov dword ptr [edi+0x64],3;
    mov eax,[esi+12]; add eax,4; mov [edi+0x74],eax;
    mov edi,[ebp+8]; cmp edi,0x10000; jb mem_bad;
    mov eax,[ebp+20]; cmp eax,4; ja mem_bad; test eax,eax; jz mem_bad;
    dec eax; add eax,edi; jc mem_bad; mov [ebp-0x98],eax;
    mov [ebp-0x9c],edi;
    mem_page: mov dword ptr [ebp-0x94],0;
    mem_retry: mov edi,[ebp-0x9c];
    cmp edi,0x80000000; jae mem_probe;
    cmp edi,[ebx+{exports['MmUserProbeAddress']}]; jae mem_bad;
    mem_probe: mov eax,edi; shr eax,22; mov edx,[eax*4+0xc0300000];
    test edx,1; jz mem_faultin; test edx,0x80; jnz mem_bad;
    mov eax,edi; shr eax,10; and eax,0x3ffffc; mov ecx,[eax+0xc0000000];
    test ecx,1; jz mem_faultin;
    mov eax,ecx; and eax,0xfffff000; cmp eax,0x2000000; jae mem_bad;
    cmp eax,0xa0000; jb mem_permissions; cmp eax,0x100000; jb mem_bad;
    mem_permissions: cmp edi,0x80000000; jae mem_kernel;
    test edx,4; jz mem_bad; test ecx,4; jz mem_bad; jmp mem_write;
    mem_kernel: test ecx,4; jnz mem_bad;
    mem_write: test edx,2; jz mem_resolve; test ecx,2; jnz mem_writable;
    mem_resolve: test dword ptr [esi+32],0x200; jz mem_bad;
    inc dword ptr [ebp-0x94]; cmp dword ptr [ebp-0x94],3; ja mem_bad;
    lea eax,[ebp-0x90]; push eax; push 0; push edi; push 1;
    sti; call {mm}; cli; test eax,eax; js mem_raise; jmp mem_retry;
    mem_writable: mov eax,[ebp-0x9c]; and eax,0xfffff000;
    mov edx,[ebp-0x98]; and edx,0xfffff000; cmp eax,edx; je mem_done;
    mov edx,[ebp-0x98]; mov [ebp-0x9c],edx; jmp mem_page;
    mem_faultin: test dword ptr [esi+32],0x200; jz mem_bad;
    inc dword ptr [ebp-0x94]; cmp dword ptr [ebp-0x94],3; ja mem_bad;
    sti; mov al,byte ptr [edi]; cli; jmp mem_retry;
    mem_bad: mov eax,0xc0000005;
    mem_raise: push eax; call {raise_status}; int3;
    mem_done: pop edi; pop esi; pop ebx; mov esp,ebp; pop ebp; ret 16;''']
    return '\n'.join(lines)
