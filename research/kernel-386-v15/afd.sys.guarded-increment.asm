; v15 guarded increment full-function dispatch RVA 10800
pushfd; pushad; call cpu_pc; cpu_pc: pop ebx; sub ebx,cpu_pc;
    call dword ptr [ebx+62608]; test eax,eax; jz native;
    popad; popfd; jmp compatible;
    native: popad; popfd;
    .byte 85,139,236,131,236,12;
    jmp 0x2c6;
    compatible:
    push ebp; mov ebp,esp; sub esp,0xc; push esi; push edi;
    mov esi,[ebp+8]; add esi,4;
    initial_read: mov edi,[esi]; test edi,edi; jz initial_zero;
    lea edx,[edi+1]; mov eax,edi; mov ecx,esi;
    pushfd; cli; pushad; mov ebp,esp;
    call mem_pc; mem_pc: pop ebx; sub ebx,mem_pc;
    mov edi,[ebp+4]; lea eax,[ebx+0x2e9];
    push 4; push eax; push ebp; push edi; call dword ptr [ebx+62612];
    after_prepare:
    mov esi,[ebp+4]; mov edi,[esi]; mov [ebp],edi;
    test edi,edi; jz became_zero;
    lock inc dword ptr [esi];
    mov [ebp+28],edi; lea eax,[edi+1]; mov [ebp+20],eax;
    jmp committed;
    became_zero: mov dword ptr [ebp+28],0;
    committed: popad; popfd; test edi,edi; jmp finish;
    initial_zero:
    finish: pop edi; pop esi; mov esp,ebp; setg al; pop ebp; ret 4;
