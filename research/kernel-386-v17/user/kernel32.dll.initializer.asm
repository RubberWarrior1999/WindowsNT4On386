pushad; call detect_386; test eax,eax; jz init_native;
        mov byte ptr [2012594176],1; jmp init_done;
        init_native: mov byte ptr [2012594176],2;
        init_done: popad; ret;
        detect_386:
    pushfd; pop esi;
    mov ecx,esi; xor ecx,0x200000; push ecx; popfd;
    pushfd; pop ecx; push esi; popfd;
    xor ecx,esi; test ecx,0x200000; jz no_cpuid;
    xor eax,eax; cpuid; cmp eax,1; jb deny;
    mov eax,1; cpuid;
    mov ecx,eax; shr eax,8; and eax,15;
    cmp eax,15; jne compare_family;
    shr ecx,20; and ecx,255; add eax,ecx;
    compare_family: cmp eax,3; jne deny;
    mov eax,1; ret;
    no_cpuid:
    mov ecx,esi; xor ecx,0x40000; push ecx; popfd;
    pushfd; pop ecx; push esi; popfd;
    xor ecx,esi; test ecx,0x40000; jnz deny;
    mov eax,1; ret;
    deny: xor eax,eax; ret;

