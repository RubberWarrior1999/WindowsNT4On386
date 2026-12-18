; lock cmpxchg dword ptr [ecx], edx / CLI
pushfd;
 cli;
 push edi;
 cmp eax,dword ptr [ecx];
 jne failed;
 mov dword ptr [ecx],edx;
 jmp finish;
 failed: mov eax,dword ptr [ecx];
 mov dword ptr [ecx],eax;
 finish: pushfd;
 pop edi;
 and edi,0x8d5;
 and dword ptr [esp+4],0xfffff72a;
 or [esp+4],edi;
 pop edi;
 popfd;


; lock cmpxchg dword ptr [ecx], edx / no CLI
cmp eax,dword ptr [ecx];
 jne failed;
 mov dword ptr [ecx],edx;
 jmp finish;
 failed: mov eax,dword ptr [ecx];
 mov dword ptr [ecx],eax;
 finish:

; lock cmpxchg dword ptr [esi + 0x4a4], edx / CLI
pushfd;
 cli;
 push edi;
 cmp eax,dword ptr [esi + 0x4a4];
 jne failed;
 mov dword ptr [esi + 0x4a4],edx;
 jmp finish;
 failed: mov eax,dword ptr [esi + 0x4a4];
 mov dword ptr [esi + 0x4a4],eax;
 finish: pushfd;
 pop edi;
 and edi,0x8d5;
 and dword ptr [esp+4],0xfffff72a;
 or [esp+4],edi;
 pop edi;
 popfd;


; lock cmpxchg dword ptr [esi + 0x4a4], edx / no CLI
cmp eax,dword ptr [esi + 0x4a4];
 jne failed;
 mov dword ptr [esi + 0x4a4],edx;
 jmp finish;
 failed: mov eax,dword ptr [esi + 0x4a4];
 mov dword ptr [esi + 0x4a4],eax;
 finish:

; cmpxchg dword ptr [ecx], edx / CLI
pushfd;
 cli;
 push edi;
 cmp eax,dword ptr [ecx];
 jne failed;
 mov dword ptr [ecx],edx;
 jmp finish;
 failed: mov eax,dword ptr [ecx];
 mov dword ptr [ecx],eax;
 finish: pushfd;
 pop edi;
 and edi,0x8d5;
 and dword ptr [esp+4],0xfffff72a;
 or [esp+4],edi;
 pop edi;
 popfd;


; cmpxchg dword ptr [ecx], edx / no CLI
cmp eax,dword ptr [ecx];
 jne failed;
 mov dword ptr [ecx],edx;
 jmp finish;
 failed: mov eax,dword ptr [ecx];
 mov dword ptr [ecx],eax;
 finish:

; cmpxchg dword ptr [ecx + 4], ebx / CLI
pushfd;
 cli;
 push edi;
 cmp eax,dword ptr [ecx + 4];
 jne failed;
 mov dword ptr [ecx + 4],ebx;
 jmp finish;
 failed: mov eax,dword ptr [ecx + 4];
 mov dword ptr [ecx + 4],eax;
 finish: pushfd;
 pop edi;
 and edi,0x8d5;
 and dword ptr [esp+4],0xfffff72a;
 or [esp+4],edi;
 pop edi;
 popfd;


; cmpxchg dword ptr [ecx + 4], ebx / no CLI
cmp eax,dword ptr [ecx + 4];
 jne failed;
 mov dword ptr [ecx + 4],ebx;
 jmp finish;
 failed: mov eax,dword ptr [ecx + 4];
 mov dword ptr [ecx + 4],eax;
 finish:
