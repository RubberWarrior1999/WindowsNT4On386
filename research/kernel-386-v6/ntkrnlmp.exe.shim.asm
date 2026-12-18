cli; call anchor; anchor: pop ebx; sub ebx, 918278
cmp byte ptr fs:[0x138], 3; jne original
cmp byte ptr [ebx+323568], 1; ja original
cmp word ptr [ebp+0x6c],8; je kernel_entry
cmp word ptr [ebp+0x6c],0x1b; jne original; jmp user_entry
kernel_entry: mov eax, [ebp+0x68]; sub eax, ebx
cmp eax,10791; je h0
cmp eax,22301; je h1
cmp eax,45581; je h2
cmp eax,48712; je h3
cmp eax,48796; je h4
cmp eax,49386; je h5
cmp eax,63265; je h6
cmp eax,64663; je h7
cmp eax,67869; je h8
cmp eax,68190; je h9
cmp eax,71734; je h10
cmp eax,72745; je h11
cmp eax,74176; je h12
cmp eax,74198; je h13
cmp eax,89115; je h14
cmp eax,96018; je h15
cmp eax,96376; je h16
cmp eax,114561; je h17
cmp eax,130298; je h18
cmp eax,146431; je h19
cmp eax,147682; je h20
cmp eax,200632; je h21
cmp eax,229061; je h22
cmp eax,229606; je h23
cmp eax,229834; je h24
cmp eax,229939; je h25
cmp eax,229997; je h26
cmp eax,230059; je h27
cmp eax,230096; je h28
cmp eax,234653; je h29
cmp eax,235478; je h30
cmp eax,236659; je h31
cmp eax,238009; je h32
cmp eax,238133; je h33
cmp eax,238272; je h34
cmp eax,238542; je h35
cmp eax,241272; je h36
cmp eax,241291; je h37
cmp eax,241431; je h38
cmp eax,241569; je h39
cmp eax,246887; je h40
cmp eax,267025; je h41
cmp eax,267037; je h42
cmp eax,267048; je h43
cmp eax,267164; je h44
cmp eax,288296; je h45
cmp eax,359096; je h46
cmp eax,359142; je h47
cmp eax,387047; je h48
cmp eax,418781; je h49
cmp eax,421391; je h50
cmp eax,435315; je h51
cmp eax,471199; je h52
cmp eax,471282; je h53
cmp eax,471337; je h54
cmp eax,472242; je h55
cmp eax,476190; je h56
cmp eax,494592; je h57
cmp eax,495248; je h58
cmp eax,503846; je h59
cmp eax,506325; je h60
cmp eax,508022; je h61
cmp eax,510013; je h62
cmp eax,511082; je h63
cmp eax,511863; je h64
cmp eax,513704; je h65
cmp eax,550839; je h66
cmp eax,603749; je h67
cmp eax,604460; je h68
cmp eax,604697; je h69
cmp eax,605217; je h70
cmp eax,605269; je h71
cmp eax,605552; je h72
cmp eax,605604; je h73
cmp eax,617986; je h74
cmp eax,618854; je h75
cmp eax,618909; je h76
cmp eax,634231; je h77
cmp eax,635012; je h78
cmp eax,636014; je h79
cmp eax,636030; je h80
cmp eax,641523; je h81
cmp eax,641548; je h82
cmp eax,641590; je h83
cmp eax,658544; je h84
cmp eax,685313; je h85
cmp eax,685414; je h86
cmp eax,688621; je h87
cmp eax,849897; je h88
cmp eax,855935; je h89
cmp eax,883316; je h90
jmp driver_entry
h0: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram0; cmp eax,0x100000; jb original; ram0:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h1: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram1; cmp eax,0x100000; jb original; ram1:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h2: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram2; cmp eax,0x100000; jb original; ram2:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h3: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram3; cmp eax,0x100000; jb original; ram3:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h4: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram4; cmp eax,0x100000; jb original; ram4:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h5: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram5; cmp eax,0x100000; jb original; ram5:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h6: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram6; cmp eax,0x100000; jb original; ram6:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h7: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram7; cmp eax,0x100000; jb original; ram7:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h8: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram8; cmp eax,0x100000; jb original; ram8:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h9: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram9; cmp eax,0x100000; jb original; ram9:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h10: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram10; cmp eax,0x100000; jb original; ram10:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h11: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram11; cmp eax,0x100000; jb original; ram11:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h12: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram12; cmp eax,0x100000; jb original; ram12:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h13: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram13; cmp eax,0x100000; jb original; ram13:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h14: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram14; cmp eax,0x100000; jb original; ram14:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h15: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram15; cmp eax,0x100000; jb original; ram15:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h16: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram16; cmp eax,0x100000; jb original; ram16:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h17: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],2528186352; jne original
cmp dword ptr [esi+4],1188; jne original
mov edi,1188
mov eax,[ebp+88]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram17; cmp eax,0x100000; jb original; ram17:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed17
mov edx,[ebp+60]
mov [edi],edx
jmp flags17
failed17: mov eax,[edi]; mov [ebp+0x44],eax
flags17:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],8
jmp 272680
h18: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram18; cmp eax,0x100000; jb original; ram18:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h19: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram19; cmp eax,0x100000; jb original; ram19:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h20: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram20; cmp eax,0x100000; jb original; ram20:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h21: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 272680
h22: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram22; cmp eax,0x100000; jb original; ram22:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed22
mov edx,[ebp+60]
mov [edi],edx
jmp flags22
failed22: mov eax,[edi]; mov [ebp+0x44],eax
flags22:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h23: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram23; cmp eax,0x100000; jb original; ram23:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h24: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram24; cmp eax,0x100000; jb original; ram24:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h25: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram25; cmp eax,0x100000; jb original; ram25:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h26: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram26; cmp eax,0x100000; jb original; ram26:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h27: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram27; cmp eax,0x100000; jb original; ram27:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h28: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram28; cmp eax,0x100000; jb original; ram28:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h29: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram29; cmp eax,0x100000; jb original; ram29:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h30: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram30; cmp eax,0x100000; jb original; ram30:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h31: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram31; cmp eax,0x100000; jb original; ram31:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h32: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram32; cmp eax,0x100000; jb original; ram32:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h33: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram33; cmp eax,0x100000; jb original; ram33:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h34: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram34; cmp eax,0x100000; jb original; ram34:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h35: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram35; cmp eax,0x100000; jb original; ram35:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h36: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram36; cmp eax,0x100000; jb original; ram36:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h37: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram37; cmp eax,0x100000; jb original; ram37:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h38: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram38; cmp eax,0x100000; jb original; ram38:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h39: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram39; cmp eax,0x100000; jb original; ram39:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h40: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram40; cmp eax,0x100000; jb original; ram40:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h41: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram41; cmp eax,0x100000; jb original; ram41:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h42: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram42; cmp eax,0x100000; jb original; ram42:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h43: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram43; cmp eax,0x100000; jb original; ram43:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed43
mov edx,[ebp+60]
mov [edi],edx
jmp flags43
failed43: mov eax,[edi]; mov [ebp+0x44],eax
flags43:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h44: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],297865200; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram44; cmp eax,0x100000; jb original; ram44:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+60]
pushfd; pop ecx
mov [ebp+60],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h45: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],58; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 272680
h46: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram46; cmp eax,0x100000; jb original; ram46:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h47: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram47; cmp eax,0x100000; jb original; ram47:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h48: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram48; cmp eax,0x100000; jb original; ram48:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h49: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram49; cmp eax,0x100000; jb original; ram49:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h50: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram50; cmp eax,0x100000; jb original; ram50:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h51: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram51; cmp eax,0x100000; jb original; ram51:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h52: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram52; cmp eax,0x100000; jb original; ram52:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h53: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram53; cmp eax,0x100000; jb original; ram53:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h54: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram54; cmp eax,0x100000; jb original; ram54:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h55: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram55; cmp eax,0x100000; jb original; ram55:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h56: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram56; cmp eax,0x100000; jb original; ram56:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h57: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram57; cmp eax,0x100000; jb original; ram57:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h58: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram58; cmp eax,0x100000; jb original; ram58:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h59: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram59; cmp eax,0x100000; jb original; ram59:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h60: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram60; cmp eax,0x100000; jb original; ram60:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h61: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram61; cmp eax,0x100000; jb original; ram61:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h62: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram62; cmp eax,0x100000; jb original; ram62:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h63: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram63; cmp eax,0x100000; jb original; ram63:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h64: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram64; cmp eax,0x100000; jb original; ram64:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h65: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram65; cmp eax,0x100000; jb original; ram65:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h66: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram66; cmp eax,0x100000; jb original; ram66:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h67: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram67; cmp eax,0x100000; jb original; ram67:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h68: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram68; cmp eax,0x100000; jb original; ram68:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h69: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram69; cmp eax,0x100000; jb original; ram69:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h70: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram70; cmp eax,0x100000; jb original; ram70:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h71: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram71; cmp eax,0x100000; jb original; ram71:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h72: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram72; cmp eax,0x100000; jb original; ram72:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h73: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram73; cmp eax,0x100000; jb original; ram73:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h74: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram74; cmp eax,0x100000; jb original; ram74:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h75: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram75; cmp eax,0x100000; jb original; ram75:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h76: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram76; cmp eax,0x100000; jb original; ram76:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h77: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram77; cmp eax,0x100000; jb original; ram77:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h78: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram78; cmp eax,0x100000; jb original; ram78:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h79: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram79; cmp eax,0x100000; jb original; ram79:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h80: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram80; cmp eax,0x100000; jb original; ram80:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h81: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram81; cmp eax,0x100000; jb original; ram81:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h82: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram82; cmp eax,0x100000; jb original; ram82:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h83: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram83; cmp eax,0x100000; jb original; ram83:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h84: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram84; cmp eax,0x100000; jb original; ram84:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h85: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram85; cmp eax,0x100000; jb original; ram85:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h86: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram86; cmp eax,0x100000; jb original; ram86:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h87: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram87; cmp eax,0x100000; jb original; ram87:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h88: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram88; cmp eax,0x100000; jb original; ram88:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h89: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram89; cmp eax,0x100000; jb original; ram89:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
h90: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram90; cmp eax,0x100000; jb original; ram90:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_entry: mov eax, [ebp+0x68]; sub eax, ebx
cmp eax,4159067200; je user_h0
cmp eax,4159067305; je user_h1
cmp eax,4159075981; je user_h2
cmp eax,4159075982; je user_h3
cmp eax,4159076118; je user_h4
cmp eax,4159076119; je user_h5
cmp eax,4159098198; je user_h6
cmp eax,4159098240; je user_h7
cmp eax,4159098308; je user_h8
cmp eax,4158673177; je user_h9
cmp eax,4158673197; je user_h10
cmp eax,4158673218; je user_h11
cmp eax,4158673240; je user_h12
cmp eax,4158673256; je user_h13
cmp eax,4158673178; je user_h14
cmp eax,4158673198; je user_h15
cmp eax,4158673219; je user_h16
cmp eax,4158673241; je user_h17
cmp eax,4158673257; je user_h18
jmp original
user_h0: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable0; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable0:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram0; cmp eax,0x100000; jb original; user_ram0:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h1: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable1; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable1:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram1; cmp eax,0x100000; jb original; user_ram1:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h2: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],1253117936; jne original
cmp byte ptr [esi+4],4; jne original
mov edi,4
mov eax,[ebp+60]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable2; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable2:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram2; cmp eax,0x100000; jb original; user_ram2:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed2
mov edx,[ebp+64]
mov [edi],edx
jmp user_flags2
user_failed2: mov eax,[edi]; mov [ebp+0x44],eax
user_flags2:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],5
jmp 272680
user_h3: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],72003855; jne original
mov edi,4
mov eax,[ebp+60]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable3; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable3:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram3; cmp eax,0x100000; jb original; user_ram3:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed3
mov edx,[ebp+64]
mov [edi],edx
jmp user_flags3
user_failed3: mov eax,[edi]; mov [ebp+0x44],eax
user_flags3:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h4: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],1370558448; jne original
cmp byte ptr [esi+4],4; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable4; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable4:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram4; cmp eax,0x100000; jb original; user_ram4:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed4
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags4
user_failed4: mov eax,[edi]; mov [ebp+0x44],eax
user_flags4:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],5
jmp 272680
user_h5: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],72462607; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable5; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable5:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram5; cmp eax,0x100000; jb original; user_ram5:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed5
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags5
user_failed5: mov eax,[edi]; mov [ebp+0x44],eax
user_flags5:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h6: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable6; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable6:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram6; cmp eax,0x100000; jb original; user_ram6:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h7: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable7; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable7:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram7; cmp eax,0x100000; jb original; user_ram7:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h8: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable8; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable8:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram8; cmp eax,0x100000; jb original; user_ram8:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed8
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags8
user_failed8: mov eax,[edi]; mov [ebp+0x44],eax
user_flags8:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h9: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable9; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable9:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram9; cmp eax,0x100000; jb original; user_ram9:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h10: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable10; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable10:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram10; cmp eax,0x100000; jb original; user_ram10:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h11: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable11; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable11:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram11; cmp eax,0x100000; jb original; user_ram11:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed11
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags11
user_failed11: mov eax,[edi]; mov [ebp+0x44],eax
user_flags11:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h12: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable12; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable12:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram12; cmp eax,0x100000; jb original; user_ram12:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed12
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags12
user_failed12: mov eax,[edi]; mov [ebp+0x44],eax
user_flags12:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h13: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable13; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable13:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram13; cmp eax,0x100000; jb original; user_ram13:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
user_h14: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable14; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable14:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram14; cmp eax,0x100000; jb original; user_ram14:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
user_h15: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable15; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable15:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram15; cmp eax,0x100000; jb original; user_ram15:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
user_h16: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable16; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable16:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram16; cmp eax,0x100000; jb original; user_ram16:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed16
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags16
user_failed16: mov eax,[edi]; mov [ebp+0x44],eax
user_flags16:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
user_h17: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable17; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable17:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram17; cmp eax,0x100000; jb original; user_ram17:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne user_failed17
mov edx,[ebp+60]
mov [edi],edx
jmp user_flags17
user_failed17: mov eax,[edi]; mov [ebp+0x44],eax
user_flags17:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
user_h18: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable18; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable18:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram18; cmp eax,0x100000; jb original; user_ram18:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
user_fault_cow: mov dword ptr [ebp+0x64],7; jmp user_fault_dispatch; user_fault_absent: mov dword ptr [ebp+0x64],6; user_fault_dispatch: mov cr2,edi; jmp 283188
driver_entry: lea esi,[ebx+349408]; mov edi,[esi]; mov ecx,256
driver_loop: cmp edi,esi; je original; test ecx,ecx; jz original; dec ecx
mov edx,[edi+0x18]; mov eax,[ebp+0x68]; sub eax,edx; cmp eax,[edi+0x20]; jb driver_found
mov edi,[edi]; jmp driver_loop
driver_found: cmp word ptr [edi+0x2c],16; jne original; cmp dword ptr [edi+0x40],435609; jne original
mov esi,[edi+0x30]
mov edx,[esi+0]; or edx,0x00200020; cmp edx,7602286; jne original
mov edx,[esi+4]; or edx,0x00200020; cmp edx,7536742; jne original
mov edx,[esi+8]; or edx,0x00200020; cmp edx,7536686; jne original
mov edx,[esi+12]; or edx,0x00200020; cmp edx,7536761; jne original
cmp eax,1895; je driver_h0
cmp eax,1917; je driver_h1
cmp eax,1936; je driver_h2
cmp eax,1978; je driver_h3
cmp eax,1999; je driver_h4
cmp eax,2679; je driver_h5
cmp eax,2698; je driver_h6
cmp eax,2717; je driver_h7
cmp eax,2781; je driver_h8
cmp eax,2802; je driver_h9
cmp eax,3059; je driver_h10
cmp eax,3406; je driver_h11
cmp eax,3547; je driver_h12
cmp eax,3582; je driver_h13
cmp eax,3632; je driver_h14
cmp eax,3667; je driver_h15
cmp eax,24297; je driver_h16
cmp eax,46460; je driver_h17
cmp eax,47700; je driver_h18
cmp eax,57178; je driver_h19
cmp eax,60822; je driver_h20
cmp eax,68881; je driver_h21
cmp eax,107485; je driver_h22
cmp eax,108345; je driver_h23
cmp eax,118127; je driver_h24
cmp eax,118183; je driver_h25
cmp eax,127749; je driver_h26
cmp eax,128000; je driver_h27
cmp eax,179004; je driver_h28
cmp eax,188974; je driver_h29
cmp eax,189008; je driver_h30
cmp eax,189811; je driver_h31
cmp eax,193740; je driver_h32
cmp eax,193789; je driver_h33
cmp eax,208652; je driver_h34
cmp eax,208746; je driver_h35
cmp eax,208914; je driver_h36
cmp eax,208945; je driver_h37
cmp eax,209982; je driver_h38
cmp eax,230847; je driver_h39
cmp eax,230928; je driver_h40
cmp eax,258472; je driver_h41
cmp eax,258546; je driver_h42
cmp eax,283024; je driver_h43
cmp eax,283592; je driver_h44
cmp eax,283623; je driver_h45
cmp eax,285580; je driver_h46
cmp eax,297625; je driver_h47
cmp eax,297912; je driver_h48
cmp eax,298353; je driver_h49
cmp eax,298711; je driver_h50
cmp eax,298782; je driver_h51
cmp eax,299153; je driver_h52
cmp eax,299354; je driver_h53
cmp eax,299500; je driver_h54
cmp eax,299534; je driver_h55
cmp eax,300360; je driver_h56
cmp eax,300560; je driver_h57
cmp eax,300637; je driver_h58
cmp eax,337345; je driver_h59
cmp eax,337410; je driver_h60
cmp eax,337511; je driver_h61
jmp original
driver_h0: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram0; cmp eax,0x100000; jb original; driver_ram0:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h1: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram1; cmp eax,0x100000; jb original; driver_ram1:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h2: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram2; cmp eax,0x100000; jb original; driver_ram2:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h3: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram3; cmp eax,0x100000; jb original; driver_ram3:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h4: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram4; cmp eax,0x100000; jb original; driver_ram4:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h5: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram5; cmp eax,0x100000; jb original; driver_ram5:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h6: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram6; cmp eax,0x100000; jb original; driver_ram6:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h7: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram7; cmp eax,0x100000; jb original; driver_ram7:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h8: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram8; cmp eax,0x100000; jb original; driver_ram8:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h9: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram9; cmp eax,0x100000; jb original; driver_ram9:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h10: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram10; cmp eax,0x100000; jb original; driver_ram10:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h11: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram11; cmp eax,0x100000; jb original; driver_ram11:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h12: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram12; cmp eax,0x100000; jb original; driver_ram12:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h13: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram13; cmp eax,0x100000; jb original; driver_ram13:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h14: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram14; cmp eax,0x100000; jb original; driver_ram14:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h15: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram15; cmp eax,0x100000; jb original; driver_ram15:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h16: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram16; cmp eax,0x100000; jb original; driver_ram16:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h17: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram17; cmp eax,0x100000; jb original; driver_ram17:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h18: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram18; cmp eax,0x100000; jb original; driver_ram18:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h19: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram19; cmp eax,0x100000; jb original; driver_ram19:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h20: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram20; cmp eax,0x100000; jb original; driver_ram20:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h21: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram21; cmp eax,0x100000; jb original; driver_ram21:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h22: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram22; cmp eax,0x100000; jb original; driver_ram22:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h23: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram23; cmp eax,0x100000; jb original; driver_ram23:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h24: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram24; cmp eax,0x100000; jb original; driver_ram24:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h25: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram25; cmp eax,0x100000; jb original; driver_ram25:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h26: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram26; cmp eax,0x100000; jb original; driver_ram26:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h27: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram27; cmp eax,0x100000; jb original; driver_ram27:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h28: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram28; cmp eax,0x100000; jb original; driver_ram28:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h29: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram29; cmp eax,0x100000; jb original; driver_ram29:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h30: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram30; cmp eax,0x100000; jb original; driver_ram30:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h31: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram31; cmp eax,0x100000; jb original; driver_ram31:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h32: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram32; cmp eax,0x100000; jb original; driver_ram32:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h33: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram33; cmp eax,0x100000; jb original; driver_ram33:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h34: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram34; cmp eax,0x100000; jb original; driver_ram34:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h35: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram35; cmp eax,0x100000; jb original; driver_ram35:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h36: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram36; cmp eax,0x100000; jb original; driver_ram36:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h37: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram37; cmp eax,0x100000; jb original; driver_ram37:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h38: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram38; cmp eax,0x100000; jb original; driver_ram38:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h39: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram39; cmp eax,0x100000; jb original; driver_ram39:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h40: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram40; cmp eax,0x100000; jb original; driver_ram40:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h41: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram41; cmp eax,0x100000; jb original; driver_ram41:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h42: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram42; cmp eax,0x100000; jb original; driver_ram42:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h43: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram43; cmp eax,0x100000; jb original; driver_ram43:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h44: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram44; cmp eax,0x100000; jb original; driver_ram44:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h45: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram45; cmp eax,0x100000; jb original; driver_ram45:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h46: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram46; cmp eax,0x100000; jb original; driver_ram46:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h47: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram47; cmp eax,0x100000; jb original; driver_ram47:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h48: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram48; cmp eax,0x100000; jb original; driver_ram48:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h49: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram49; cmp eax,0x100000; jb original; driver_ram49:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h50: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram50; cmp eax,0x100000; jb original; driver_ram50:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h51: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram51; cmp eax,0x100000; jb original; driver_ram51:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h52: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram52; cmp eax,0x100000; jb original; driver_ram52:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h53: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram53; cmp eax,0x100000; jb original; driver_ram53:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h54: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram54; cmp eax,0x100000; jb original; driver_ram54:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h55: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram55; cmp eax,0x100000; jb original; driver_ram55:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h56: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram56; cmp eax,0x100000; jb original; driver_ram56:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h57: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram57; cmp eax,0x100000; jb original; driver_ram57:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h58: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram58; cmp eax,0x100000; jb original; driver_ram58:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h59: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram59; cmp eax,0x100000; jb original; driver_ram59:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h60: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram60; cmp eax,0x100000; jb original; driver_ram60:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
driver_h61: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz original; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,3; jne original
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb driver_ram61; cmp eax,0x100000; jb original; driver_ram61:
cli
mov eax,[edi]
mov edx,eax
add edx,[ebp+68]
pushfd; pop ecx
mov [ebp+68],eax
mov [edi],edx
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
original: test byte ptr [ebp+0x6c],1; jz 277566; jmp 277519