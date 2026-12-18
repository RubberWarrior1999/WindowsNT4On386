push ebp; mov ebp,esp;
 push dword ptr [ebp+20]; push dword ptr [ebp+16];
 push dword ptr [ebp+12]; push dword ptr [ebp+8]; call 183050;
 push ebx; push ecx; push edx;
 call cow_pc; cow_pc: pop ebx; sub ebx,cow_pc;
 cmp byte ptr fs:[0x138],3; jne cow_done;
 cmp byte ptr [ebx+308288],1; jne cow_done;
 test eax,eax; js cow_done;
 mov ecx,[ebp+12]; cmp ecx,0x10000; jb cow_done;
 cmp ecx,[ebx+330768]; jae cow_done;
 mov edx,ecx; shr edx,22; mov edx,[edx*4+0xc0300000];
 and edx,0x87; cmp edx,7; jne cow_done;
 shr ecx,10; and ecx,0x003ffffc; mov edx,[ecx+0xc0000000];
 and edx,0x207; cmp edx,0x205; jne cow_done;
 push dword ptr [ebp+20]; push dword ptr [ebp+16];
 push dword ptr [ebp+12]; push 1; call 183050;
 cow_done: pop edx; pop ecx; pop ebx; mov esp,ebp; pop ebp; ret 16