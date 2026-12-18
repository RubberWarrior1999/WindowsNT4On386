mov ax,0x23; mov ds,ax; mov es,ax;
    mov dword ptr [0x7000],1; lock neg dword ptr [0x7000]; pushfd; pop eax; mov [0x7004],eax;
    mov dword ptr [0x7008],1; neg dword ptr [0x7008]; pushfd; pop eax; mov [0x700c],eax;
    mov ax,cs; movzx eax,ax; mov [0x7010],eax;
    mov dword ptr [0x701c],0xc0dec0de; spin: jmp spin;
