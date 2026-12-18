push ebx;push ebp;mov ebx,ecx;mov ebp,[edx];mov ecx,[edx+4];mov edx,[esp+12];mov eax,[edx];mov edx,[edx+4];
    pushfd;cli;cmp eax,[ebx];jne mismatch;cmp edx,[ebx+4];jne mismatch;mov [ebx],ebp;mov [ebx+4],ecx;
    done:popfd;pop ebp;pop ebx;ret 8;
    mismatch:mov eax,[ebx];mov edx,[ebx+4];jmp done;