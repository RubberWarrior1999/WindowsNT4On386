; Study only. Resident writable RAM; one CPU; CPU/paging wrappers excluded.
push ebp; mov ebp,esp; sub esp,0xc; push esi; push edi;
    mov esi,[ebp+8]; add esi,4; pushfd; cli;
    mov edi,[esi]; test edi,edi; jz done;
    lea edx,[edi+1]; mov eax,edi; mov ecx,esi; lock inc dword ptr [esi];
    done: popfd; test edi,edi; pop edi; pop esi; mov esp,ebp;
    setg al; pop ebp; ret 4;
