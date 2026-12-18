cli; call anchor; anchor: pop ebx; sub ebx,993286
cmp word ptr [ebp+0x6c],8; jne 900672; cmp byte ptr fs:[0x138],3; jne 900672
cmp byte ptr [ebx+308288],1; jne 900672
lea esi,[ebx+334112]; mov edi,[esi]; mov ecx,512
module_loop: cmp edi,esi; je 900672; test ecx,ecx; jz 900672; dec ecx
mov eax,[ebp+0x68]; sub eax,[edi+0x18]; cmp eax,[edi+0x20]; jb module_found
mov edi,[edi]; jmp module_loop
module_found: cmp word ptr [edi+0x2c],14; jne 900672; cmp dword ptr [edi+0x40],109252; jne 900672
cmp dword ptr [edi+0x20],90112; jne 900672; mov esi,[edi+0x30]
mov edx,[esi+0]; or edx,0x00200020; cmp edx,6750326; jne 900672
mov edx,[esi+4]; or edx,0x00200020; cmp edx,3014753; jne 900672
mov edx,[esi+8]; or edx,0x00200020; cmp edx,7077988; jne 900672
mov dx,[esi+12]; or dx,0x20; cmp dx,108; jne 900672
cmp eax,32294; je swap0
cmp eax,32303; je swap1
cmp eax,36641; je swap2
cmp eax,36646; je swap3
cmp eax,36660; je swap4
cmp eax,36665; je swap5
cmp eax,36679; je swap6
cmp eax,36704; je swap7
cmp eax,36721; je swap8
cmp eax,36726; je swap9
cmp eax,36740; je swap10
cmp eax,36745; je swap11
cmp eax,36759; je swap12
jmp 900672
swap0: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap1: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap2: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne 900672; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap3: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap4: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne 900672; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap5: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap6: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap7: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap8: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne 900672; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap9: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap10: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne 900672; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap11: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
swap12: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne 900672; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164