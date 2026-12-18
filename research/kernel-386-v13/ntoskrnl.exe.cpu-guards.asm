pushfd; pushad;
    cmp byte ptr fs:[0x138],3; jne ud_native;
    call detect_386; test eax,eax; jz ud_native;
    popad; popfd; jmp 993280;
    ud_native: popad; popfd;
    test byte ptr [ebp+0x6c],1; jz 265015;
    jmp 264969;
cow_entry:
pushfd; pushad;
    cmp byte ptr fs:[0x138],3; jne cow_native;
    call detect_386; test eax,eax; jz cow_native;
    popad; popfd; jmp 993088;
    cow_native: popad; popfd; jmp 183050;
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
