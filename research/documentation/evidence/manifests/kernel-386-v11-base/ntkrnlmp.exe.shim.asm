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
cmp edi,0x80000000; jae admitted_address_0; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_0:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_0; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_0:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_0; cmp edx,7; je kernel_writable_0; cmp edx,5; jne original; jmp operand_cow_0; supervisor_operand_0: cmp edx,3; je kernel_writable_0; cmp edx,1; jne original; operand_cow_0: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_0:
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
cmp edi,0x80000000; jae admitted_address_1; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_1:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_1; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_1:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_1; cmp edx,7; je kernel_writable_1; cmp edx,5; jne original; jmp operand_cow_1; supervisor_operand_1: cmp edx,3; je kernel_writable_1; cmp edx,1; jne original; operand_cow_1: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_1:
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
cmp edi,0x80000000; jae admitted_address_2; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_2:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_2; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_2:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_2; cmp edx,7; je kernel_writable_2; cmp edx,5; jne original; jmp operand_cow_2; supervisor_operand_2: cmp edx,3; je kernel_writable_2; cmp edx,1; jne original; operand_cow_2: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_2:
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
cmp edi,0x80000000; jae admitted_address_3; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_3:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_3; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_3:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_3; cmp edx,7; je kernel_writable_3; cmp edx,5; jne original; jmp operand_cow_3; supervisor_operand_3: cmp edx,3; je kernel_writable_3; cmp edx,1; jne original; operand_cow_3: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_3:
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
cmp edi,0x80000000; jae admitted_address_4; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_4:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_4; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_4:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_4; cmp edx,7; je kernel_writable_4; cmp edx,5; jne original; jmp operand_cow_4; supervisor_operand_4: cmp edx,3; je kernel_writable_4; cmp edx,1; jne original; operand_cow_4: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_4:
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
cmp edi,0x80000000; jae admitted_address_5; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_5:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_5; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_5:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_5; cmp edx,7; je kernel_writable_5; cmp edx,5; jne original; jmp operand_cow_5; supervisor_operand_5: cmp edx,3; je kernel_writable_5; cmp edx,1; jne original; operand_cow_5: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_5:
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
cmp edi,0x80000000; jae admitted_address_6; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_6:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_6; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_6:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_6; cmp edx,7; je kernel_writable_6; cmp edx,5; jne original; jmp operand_cow_6; supervisor_operand_6: cmp edx,3; je kernel_writable_6; cmp edx,1; jne original; operand_cow_6: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_6:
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
cmp edi,0x80000000; jae admitted_address_7; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_7:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_7; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_7:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_7; cmp edx,7; je kernel_writable_7; cmp edx,5; jne original; jmp operand_cow_7; supervisor_operand_7: cmp edx,3; je kernel_writable_7; cmp edx,1; jne original; operand_cow_7: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_7:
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
cmp edi,0x80000000; jae admitted_address_8; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_8:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_8; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_8:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_8; cmp edx,7; je kernel_writable_8; cmp edx,5; jne original; jmp operand_cow_8; supervisor_operand_8: cmp edx,3; je kernel_writable_8; cmp edx,1; jne original; operand_cow_8: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_8:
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
cmp edi,0x80000000; jae admitted_address_9; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_9:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_9; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_9:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_9; cmp edx,7; je kernel_writable_9; cmp edx,5; jne original; jmp operand_cow_9; supervisor_operand_9: cmp edx,3; je kernel_writable_9; cmp edx,1; jne original; operand_cow_9: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_9:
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
cmp edi,0x80000000; jae admitted_address_10; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_10:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_10; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_10:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_10; cmp edx,7; je kernel_writable_10; cmp edx,5; jne original; jmp operand_cow_10; supervisor_operand_10: cmp edx,3; je kernel_writable_10; cmp edx,1; jne original; operand_cow_10: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_10:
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
cmp edi,0x80000000; jae admitted_address_11; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_11:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_11; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_11:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_11; cmp edx,7; je kernel_writable_11; cmp edx,5; jne original; jmp operand_cow_11; supervisor_operand_11: cmp edx,3; je kernel_writable_11; cmp edx,1; jne original; operand_cow_11: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_11:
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
cmp edi,0x80000000; jae admitted_address_12; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_12:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_12; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_12:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_12; cmp edx,7; je kernel_writable_12; cmp edx,5; jne original; jmp operand_cow_12; supervisor_operand_12: cmp edx,3; je kernel_writable_12; cmp edx,1; jne original; operand_cow_12: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_12:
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
cmp edi,0x80000000; jae admitted_address_13; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_13:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_13; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_13:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_13; cmp edx,7; je kernel_writable_13; cmp edx,5; jne original; jmp operand_cow_13; supervisor_operand_13: cmp edx,3; je kernel_writable_13; cmp edx,1; jne original; operand_cow_13: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_13:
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
cmp edi,0x80000000; jae admitted_address_14; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_14:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_14; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_14:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_14; cmp edx,7; je kernel_writable_14; cmp edx,5; jne original; jmp operand_cow_14; supervisor_operand_14: cmp edx,3; je kernel_writable_14; cmp edx,1; jne original; operand_cow_14: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_14:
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
cmp edi,0x80000000; jae admitted_address_15; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_15:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_15; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_15:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_15; cmp edx,7; je kernel_writable_15; cmp edx,5; jne original; jmp operand_cow_15; supervisor_operand_15: cmp edx,3; je kernel_writable_15; cmp edx,1; jne original; operand_cow_15: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_15:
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
cmp edi,0x80000000; jae admitted_address_16; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_16:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_16; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_16:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_16; cmp edx,7; je kernel_writable_16; cmp edx,5; jne original; jmp operand_cow_16; supervisor_operand_16: cmp edx,3; je kernel_writable_16; cmp edx,1; jne original; operand_cow_16: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_16:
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
cmp edi,0x80000000; jae admitted_address_17; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_17:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_17; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_17:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_17; cmp edx,7; je kernel_writable_17; cmp edx,5; jne original; jmp operand_cow_17; supervisor_operand_17: cmp edx,3; je kernel_writable_17; cmp edx,1; jne original; operand_cow_17: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_17:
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
cmp edi,0x80000000; jae admitted_address_18; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_18:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_18; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_18:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_18; cmp edx,7; je kernel_writable_18; cmp edx,5; jne original; jmp operand_cow_18; supervisor_operand_18: cmp edx,3; je kernel_writable_18; cmp edx,1; jne original; operand_cow_18: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_18:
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
cmp edi,0x80000000; jae admitted_address_19; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_19:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_19; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_19:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_19; cmp edx,7; je kernel_writable_19; cmp edx,5; jne original; jmp operand_cow_19; supervisor_operand_19: cmp edx,3; je kernel_writable_19; cmp edx,1; jne original; operand_cow_19: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_19:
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
cmp edi,0x80000000; jae admitted_address_20; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_20:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_20; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_20:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_20; cmp edx,7; je kernel_writable_20; cmp edx,5; jne original; jmp operand_cow_20; supervisor_operand_20: cmp edx,3; je kernel_writable_20; cmp edx,1; jne original; operand_cow_20: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_20:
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
cmp edi,0x80000000; jae admitted_address_21; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_21:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_21; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_21:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_21; cmp edx,7; je kernel_writable_21; cmp edx,5; jne original; jmp operand_cow_21; supervisor_operand_21: cmp edx,3; je kernel_writable_21; cmp edx,1; jne original; operand_cow_21: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_21:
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
cmp edi,0x80000000; jae admitted_address_22; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_22:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_22; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_22:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_22; cmp edx,7; je kernel_writable_22; cmp edx,5; jne original; jmp operand_cow_22; supervisor_operand_22: cmp edx,3; je kernel_writable_22; cmp edx,1; jne original; operand_cow_22: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_22:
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
cmp edi,0x80000000; jae admitted_address_23; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_23:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_23; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_23:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_23; cmp edx,7; je kernel_writable_23; cmp edx,5; jne original; jmp operand_cow_23; supervisor_operand_23: cmp edx,3; je kernel_writable_23; cmp edx,1; jne original; operand_cow_23: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_23:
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
cmp edi,0x80000000; jae admitted_address_24; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_24:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_24; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_24:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_24; cmp edx,7; je kernel_writable_24; cmp edx,5; jne original; jmp operand_cow_24; supervisor_operand_24: cmp edx,3; je kernel_writable_24; cmp edx,1; jne original; operand_cow_24: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_24:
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
cmp edi,0x80000000; jae admitted_address_25; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_25:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_25; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_25:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_25; cmp edx,7; je kernel_writable_25; cmp edx,5; jne original; jmp operand_cow_25; supervisor_operand_25: cmp edx,3; je kernel_writable_25; cmp edx,1; jne original; operand_cow_25: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_25:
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
cmp edi,0x80000000; jae admitted_address_26; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_26:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_26; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_26:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_26; cmp edx,7; je kernel_writable_26; cmp edx,5; jne original; jmp operand_cow_26; supervisor_operand_26: cmp edx,3; je kernel_writable_26; cmp edx,1; jne original; operand_cow_26: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_26:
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
cmp edi,0x80000000; jae admitted_address_27; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_27:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_27; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_27:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_27; cmp edx,7; je kernel_writable_27; cmp edx,5; jne original; jmp operand_cow_27; supervisor_operand_27: cmp edx,3; je kernel_writable_27; cmp edx,1; jne original; operand_cow_27: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_27:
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
cmp edi,0x80000000; jae admitted_address_28; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_28:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_28; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_28:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_28; cmp edx,7; je kernel_writable_28; cmp edx,5; jne original; jmp operand_cow_28; supervisor_operand_28: cmp edx,3; je kernel_writable_28; cmp edx,1; jne original; operand_cow_28: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_28:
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
cmp edi,0x80000000; jae admitted_address_29; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_29:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_29; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_29:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_29; cmp edx,7; je kernel_writable_29; cmp edx,5; jne original; jmp operand_cow_29; supervisor_operand_29: cmp edx,3; je kernel_writable_29; cmp edx,1; jne original; operand_cow_29: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_29:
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
cmp edi,0x80000000; jae admitted_address_30; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_30:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_30; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_30:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_30; cmp edx,7; je kernel_writable_30; cmp edx,5; jne original; jmp operand_cow_30; supervisor_operand_30: cmp edx,3; je kernel_writable_30; cmp edx,1; jne original; operand_cow_30: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_30:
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
cmp edi,0x80000000; jae admitted_address_31; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_31:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_31; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_31:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_31; cmp edx,7; je kernel_writable_31; cmp edx,5; jne original; jmp operand_cow_31; supervisor_operand_31: cmp edx,3; je kernel_writable_31; cmp edx,1; jne original; operand_cow_31: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_31:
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
cmp edi,0x80000000; jae admitted_address_32; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_32:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_32; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_32:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_32; cmp edx,7; je kernel_writable_32; cmp edx,5; jne original; jmp operand_cow_32; supervisor_operand_32: cmp edx,3; je kernel_writable_32; cmp edx,1; jne original; operand_cow_32: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_32:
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
cmp edi,0x80000000; jae admitted_address_33; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_33:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_33; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_33:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_33; cmp edx,7; je kernel_writable_33; cmp edx,5; jne original; jmp operand_cow_33; supervisor_operand_33: cmp edx,3; je kernel_writable_33; cmp edx,1; jne original; operand_cow_33: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_33:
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
cmp edi,0x80000000; jae admitted_address_34; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_34:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_34; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_34:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_34; cmp edx,7; je kernel_writable_34; cmp edx,5; jne original; jmp operand_cow_34; supervisor_operand_34: cmp edx,3; je kernel_writable_34; cmp edx,1; jne original; operand_cow_34: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_34:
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
cmp edi,0x80000000; jae admitted_address_35; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_35:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_35; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_35:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_35; cmp edx,7; je kernel_writable_35; cmp edx,5; jne original; jmp operand_cow_35; supervisor_operand_35: cmp edx,3; je kernel_writable_35; cmp edx,1; jne original; operand_cow_35: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_35:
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
cmp edi,0x80000000; jae admitted_address_36; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_36:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_36; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_36:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_36; cmp edx,7; je kernel_writable_36; cmp edx,5; jne original; jmp operand_cow_36; supervisor_operand_36: cmp edx,3; je kernel_writable_36; cmp edx,1; jne original; operand_cow_36: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_36:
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
cmp edi,0x80000000; jae admitted_address_37; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_37:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_37; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_37:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_37; cmp edx,7; je kernel_writable_37; cmp edx,5; jne original; jmp operand_cow_37; supervisor_operand_37: cmp edx,3; je kernel_writable_37; cmp edx,1; jne original; operand_cow_37: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_37:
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
cmp edi,0x80000000; jae admitted_address_38; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_38:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_38; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_38:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_38; cmp edx,7; je kernel_writable_38; cmp edx,5; jne original; jmp operand_cow_38; supervisor_operand_38: cmp edx,3; je kernel_writable_38; cmp edx,1; jne original; operand_cow_38: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_38:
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
cmp edi,0x80000000; jae admitted_address_39; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_39:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_39; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_39:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_39; cmp edx,7; je kernel_writable_39; cmp edx,5; jne original; jmp operand_cow_39; supervisor_operand_39: cmp edx,3; je kernel_writable_39; cmp edx,1; jne original; operand_cow_39: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_39:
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
cmp edi,0x80000000; jae admitted_address_40; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_40:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_40; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_40:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_40; cmp edx,7; je kernel_writable_40; cmp edx,5; jne original; jmp operand_cow_40; supervisor_operand_40: cmp edx,3; je kernel_writable_40; cmp edx,1; jne original; operand_cow_40: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_40:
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
cmp edi,0x80000000; jae admitted_address_41; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_41:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_41; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_41:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_41; cmp edx,7; je kernel_writable_41; cmp edx,5; jne original; jmp operand_cow_41; supervisor_operand_41: cmp edx,3; je kernel_writable_41; cmp edx,1; jne original; operand_cow_41: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_41:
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
cmp edi,0x80000000; jae admitted_address_42; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_42:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_42; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_42:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_42; cmp edx,7; je kernel_writable_42; cmp edx,5; jne original; jmp operand_cow_42; supervisor_operand_42: cmp edx,3; je kernel_writable_42; cmp edx,1; jne original; operand_cow_42: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_42:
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
cmp edi,0x80000000; jae admitted_address_43; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_43:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_43; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_43:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_43; cmp edx,7; je kernel_writable_43; cmp edx,5; jne original; jmp operand_cow_43; supervisor_operand_43: cmp edx,3; je kernel_writable_43; cmp edx,1; jne original; operand_cow_43: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_43:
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
cmp edi,0x80000000; jae admitted_address_44; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_44:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_44; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_44:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_44; cmp edx,7; je kernel_writable_44; cmp edx,5; jne original; jmp operand_cow_44; supervisor_operand_44: cmp edx,3; je kernel_writable_44; cmp edx,1; jne original; operand_cow_44: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_44:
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
cmp edi,0x80000000; jae admitted_address_45; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_45:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_45; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_45:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_45; cmp edx,7; je kernel_writable_45; cmp edx,5; jne original; jmp operand_cow_45; supervisor_operand_45: cmp edx,3; je kernel_writable_45; cmp edx,1; jne original; operand_cow_45: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_45:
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
cmp edi,0x80000000; jae admitted_address_46; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_46:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_46; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_46:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_46; cmp edx,7; je kernel_writable_46; cmp edx,5; jne original; jmp operand_cow_46; supervisor_operand_46: cmp edx,3; je kernel_writable_46; cmp edx,1; jne original; operand_cow_46: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_46:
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
cmp edi,0x80000000; jae admitted_address_47; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_47:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_47; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_47:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_47; cmp edx,7; je kernel_writable_47; cmp edx,5; jne original; jmp operand_cow_47; supervisor_operand_47: cmp edx,3; je kernel_writable_47; cmp edx,1; jne original; operand_cow_47: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_47:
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
cmp edi,0x80000000; jae admitted_address_48; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_48:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_48; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_48:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_48; cmp edx,7; je kernel_writable_48; cmp edx,5; jne original; jmp operand_cow_48; supervisor_operand_48: cmp edx,3; je kernel_writable_48; cmp edx,1; jne original; operand_cow_48: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_48:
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
cmp edi,0x80000000; jae admitted_address_49; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_49:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_49; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_49:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_49; cmp edx,7; je kernel_writable_49; cmp edx,5; jne original; jmp operand_cow_49; supervisor_operand_49: cmp edx,3; je kernel_writable_49; cmp edx,1; jne original; operand_cow_49: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_49:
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
cmp edi,0x80000000; jae admitted_address_50; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_50:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_50; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_50:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_50; cmp edx,7; je kernel_writable_50; cmp edx,5; jne original; jmp operand_cow_50; supervisor_operand_50: cmp edx,3; je kernel_writable_50; cmp edx,1; jne original; operand_cow_50: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_50:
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
cmp edi,0x80000000; jae admitted_address_51; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_51:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_51; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_51:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_51; cmp edx,7; je kernel_writable_51; cmp edx,5; jne original; jmp operand_cow_51; supervisor_operand_51: cmp edx,3; je kernel_writable_51; cmp edx,1; jne original; operand_cow_51: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_51:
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
cmp edi,0x80000000; jae admitted_address_52; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_52:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_52; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_52:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_52; cmp edx,7; je kernel_writable_52; cmp edx,5; jne original; jmp operand_cow_52; supervisor_operand_52: cmp edx,3; je kernel_writable_52; cmp edx,1; jne original; operand_cow_52: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_52:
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
cmp edi,0x80000000; jae admitted_address_53; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_53:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_53; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_53:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_53; cmp edx,7; je kernel_writable_53; cmp edx,5; jne original; jmp operand_cow_53; supervisor_operand_53: cmp edx,3; je kernel_writable_53; cmp edx,1; jne original; operand_cow_53: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_53:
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
cmp edi,0x80000000; jae admitted_address_54; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_54:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_54; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_54:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_54; cmp edx,7; je kernel_writable_54; cmp edx,5; jne original; jmp operand_cow_54; supervisor_operand_54: cmp edx,3; je kernel_writable_54; cmp edx,1; jne original; operand_cow_54: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_54:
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
cmp edi,0x80000000; jae admitted_address_55; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_55:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_55; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_55:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_55; cmp edx,7; je kernel_writable_55; cmp edx,5; jne original; jmp operand_cow_55; supervisor_operand_55: cmp edx,3; je kernel_writable_55; cmp edx,1; jne original; operand_cow_55: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_55:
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
cmp edi,0x80000000; jae admitted_address_56; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_56:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_56; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_56:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_56; cmp edx,7; je kernel_writable_56; cmp edx,5; jne original; jmp operand_cow_56; supervisor_operand_56: cmp edx,3; je kernel_writable_56; cmp edx,1; jne original; operand_cow_56: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_56:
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
cmp edi,0x80000000; jae admitted_address_57; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_57:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_57; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_57:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_57; cmp edx,7; je kernel_writable_57; cmp edx,5; jne original; jmp operand_cow_57; supervisor_operand_57: cmp edx,3; je kernel_writable_57; cmp edx,1; jne original; operand_cow_57: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_57:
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
cmp edi,0x80000000; jae admitted_address_58; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_58:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_58; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_58:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_58; cmp edx,7; je kernel_writable_58; cmp edx,5; jne original; jmp operand_cow_58; supervisor_operand_58: cmp edx,3; je kernel_writable_58; cmp edx,1; jne original; operand_cow_58: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_58:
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
cmp edi,0x80000000; jae admitted_address_59; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_59:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_59; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_59:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_59; cmp edx,7; je kernel_writable_59; cmp edx,5; jne original; jmp operand_cow_59; supervisor_operand_59: cmp edx,3; je kernel_writable_59; cmp edx,1; jne original; operand_cow_59: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_59:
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
cmp edi,0x80000000; jae admitted_address_60; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_60:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_60; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_60:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_60; cmp edx,7; je kernel_writable_60; cmp edx,5; jne original; jmp operand_cow_60; supervisor_operand_60: cmp edx,3; je kernel_writable_60; cmp edx,1; jne original; operand_cow_60: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_60:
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
cmp edi,0x80000000; jae admitted_address_61; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_61:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_61; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_61:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_61; cmp edx,7; je kernel_writable_61; cmp edx,5; jne original; jmp operand_cow_61; supervisor_operand_61: cmp edx,3; je kernel_writable_61; cmp edx,1; jne original; operand_cow_61: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_61:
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
cmp edi,0x80000000; jae admitted_address_62; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_62:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_62; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_62:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_62; cmp edx,7; je kernel_writable_62; cmp edx,5; jne original; jmp operand_cow_62; supervisor_operand_62: cmp edx,3; je kernel_writable_62; cmp edx,1; jne original; operand_cow_62: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_62:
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
cmp edi,0x80000000; jae admitted_address_63; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_63:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_63; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_63:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_63; cmp edx,7; je kernel_writable_63; cmp edx,5; jne original; jmp operand_cow_63; supervisor_operand_63: cmp edx,3; je kernel_writable_63; cmp edx,1; jne original; operand_cow_63: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_63:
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
cmp edi,0x80000000; jae admitted_address_64; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_64:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_64; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_64:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_64; cmp edx,7; je kernel_writable_64; cmp edx,5; jne original; jmp operand_cow_64; supervisor_operand_64: cmp edx,3; je kernel_writable_64; cmp edx,1; jne original; operand_cow_64: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_64:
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
cmp edi,0x80000000; jae admitted_address_65; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_65:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_65; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_65:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_65; cmp edx,7; je kernel_writable_65; cmp edx,5; jne original; jmp operand_cow_65; supervisor_operand_65: cmp edx,3; je kernel_writable_65; cmp edx,1; jne original; operand_cow_65: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_65:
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
cmp edi,0x80000000; jae admitted_address_66; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_66:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_66; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_66:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_66; cmp edx,7; je kernel_writable_66; cmp edx,5; jne original; jmp operand_cow_66; supervisor_operand_66: cmp edx,3; je kernel_writable_66; cmp edx,1; jne original; operand_cow_66: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_66:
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
cmp edi,0x80000000; jae admitted_address_67; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_67:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_67; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_67:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_67; cmp edx,7; je kernel_writable_67; cmp edx,5; jne original; jmp operand_cow_67; supervisor_operand_67: cmp edx,3; je kernel_writable_67; cmp edx,1; jne original; operand_cow_67: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_67:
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
cmp edi,0x80000000; jae admitted_address_68; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_68:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_68; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_68:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_68; cmp edx,7; je kernel_writable_68; cmp edx,5; jne original; jmp operand_cow_68; supervisor_operand_68: cmp edx,3; je kernel_writable_68; cmp edx,1; jne original; operand_cow_68: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_68:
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
cmp edi,0x80000000; jae admitted_address_69; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_69:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_69; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_69:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_69; cmp edx,7; je kernel_writable_69; cmp edx,5; jne original; jmp operand_cow_69; supervisor_operand_69: cmp edx,3; je kernel_writable_69; cmp edx,1; jne original; operand_cow_69: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_69:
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
cmp edi,0x80000000; jae admitted_address_70; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_70:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_70; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_70:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_70; cmp edx,7; je kernel_writable_70; cmp edx,5; jne original; jmp operand_cow_70; supervisor_operand_70: cmp edx,3; je kernel_writable_70; cmp edx,1; jne original; operand_cow_70: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_70:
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
cmp edi,0x80000000; jae admitted_address_71; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_71:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_71; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_71:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_71; cmp edx,7; je kernel_writable_71; cmp edx,5; jne original; jmp operand_cow_71; supervisor_operand_71: cmp edx,3; je kernel_writable_71; cmp edx,1; jne original; operand_cow_71: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_71:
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
cmp edi,0x80000000; jae admitted_address_72; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_72:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_72; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_72:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_72; cmp edx,7; je kernel_writable_72; cmp edx,5; jne original; jmp operand_cow_72; supervisor_operand_72: cmp edx,3; je kernel_writable_72; cmp edx,1; jne original; operand_cow_72: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_72:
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
cmp edi,0x80000000; jae admitted_address_73; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_73:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_73; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_73:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_73; cmp edx,7; je kernel_writable_73; cmp edx,5; jne original; jmp operand_cow_73; supervisor_operand_73: cmp edx,3; je kernel_writable_73; cmp edx,1; jne original; operand_cow_73: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_73:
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
cmp edi,0x80000000; jae admitted_address_74; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_74:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_74; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_74:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_74; cmp edx,7; je kernel_writable_74; cmp edx,5; jne original; jmp operand_cow_74; supervisor_operand_74: cmp edx,3; je kernel_writable_74; cmp edx,1; jne original; operand_cow_74: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_74:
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
cmp edi,0x80000000; jae admitted_address_75; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_75:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_75; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_75:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_75; cmp edx,7; je kernel_writable_75; cmp edx,5; jne original; jmp operand_cow_75; supervisor_operand_75: cmp edx,3; je kernel_writable_75; cmp edx,1; jne original; operand_cow_75: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_75:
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
cmp edi,0x80000000; jae admitted_address_76; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_76:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_76; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_76:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_76; cmp edx,7; je kernel_writable_76; cmp edx,5; jne original; jmp operand_cow_76; supervisor_operand_76: cmp edx,3; je kernel_writable_76; cmp edx,1; jne original; operand_cow_76: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_76:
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
cmp edi,0x80000000; jae admitted_address_77; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_77:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_77; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_77:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_77; cmp edx,7; je kernel_writable_77; cmp edx,5; jne original; jmp operand_cow_77; supervisor_operand_77: cmp edx,3; je kernel_writable_77; cmp edx,1; jne original; operand_cow_77: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_77:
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
cmp edi,0x80000000; jae admitted_address_78; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_78:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_78; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_78:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_78; cmp edx,7; je kernel_writable_78; cmp edx,5; jne original; jmp operand_cow_78; supervisor_operand_78: cmp edx,3; je kernel_writable_78; cmp edx,1; jne original; operand_cow_78: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_78:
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
cmp edi,0x80000000; jae admitted_address_79; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_79:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_79; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_79:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_79; cmp edx,7; je kernel_writable_79; cmp edx,5; jne original; jmp operand_cow_79; supervisor_operand_79: cmp edx,3; je kernel_writable_79; cmp edx,1; jne original; operand_cow_79: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_79:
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
cmp edi,0x80000000; jae admitted_address_80; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_80:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_80; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_80:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_80; cmp edx,7; je kernel_writable_80; cmp edx,5; jne original; jmp operand_cow_80; supervisor_operand_80: cmp edx,3; je kernel_writable_80; cmp edx,1; jne original; operand_cow_80: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_80:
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
cmp edi,0x80000000; jae admitted_address_81; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_81:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_81; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_81:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_81; cmp edx,7; je kernel_writable_81; cmp edx,5; jne original; jmp operand_cow_81; supervisor_operand_81: cmp edx,3; je kernel_writable_81; cmp edx,1; jne original; operand_cow_81: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_81:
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
cmp edi,0x80000000; jae admitted_address_82; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_82:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_82; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_82:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_82; cmp edx,7; je kernel_writable_82; cmp edx,5; jne original; jmp operand_cow_82; supervisor_operand_82: cmp edx,3; je kernel_writable_82; cmp edx,1; jne original; operand_cow_82: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_82:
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
cmp edi,0x80000000; jae admitted_address_83; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_83:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_83; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_83:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_83; cmp edx,7; je kernel_writable_83; cmp edx,5; jne original; jmp operand_cow_83; supervisor_operand_83: cmp edx,3; je kernel_writable_83; cmp edx,1; jne original; operand_cow_83: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_83:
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
cmp edi,0x80000000; jae admitted_address_84; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_84:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_84; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_84:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_84; cmp edx,7; je kernel_writable_84; cmp edx,5; jne original; jmp operand_cow_84; supervisor_operand_84: cmp edx,3; je kernel_writable_84; cmp edx,1; jne original; operand_cow_84: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_84:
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
cmp edi,0x80000000; jae admitted_address_85; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_85:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_85; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_85:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_85; cmp edx,7; je kernel_writable_85; cmp edx,5; jne original; jmp operand_cow_85; supervisor_operand_85: cmp edx,3; je kernel_writable_85; cmp edx,1; jne original; operand_cow_85: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_85:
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
cmp edi,0x80000000; jae admitted_address_86; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_86:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_86; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_86:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_86; cmp edx,7; je kernel_writable_86; cmp edx,5; jne original; jmp operand_cow_86; supervisor_operand_86: cmp edx,3; je kernel_writable_86; cmp edx,1; jne original; operand_cow_86: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_86:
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
cmp edi,0x80000000; jae admitted_address_87; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_87:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_87; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_87:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_87; cmp edx,7; je kernel_writable_87; cmp edx,5; jne original; jmp operand_cow_87; supervisor_operand_87: cmp edx,3; je kernel_writable_87; cmp edx,1; jne original; operand_cow_87: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_87:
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
cmp edi,0x80000000; jae admitted_address_88; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_88:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_88; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_88:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_88; cmp edx,7; je kernel_writable_88; cmp edx,5; jne original; jmp operand_cow_88; supervisor_operand_88: cmp edx,3; je kernel_writable_88; cmp edx,1; jne original; operand_cow_88: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_88:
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
cmp eax,3756597625; je user_h19
cmp eax,3756597702; je user_h20
cmp eax,3756597722; je user_h21
cmp eax,3756597777; je user_h22
cmp eax,3756597797; je user_h23
cmp eax,3756597998; je user_h24
cmp eax,3756598018; je user_h25
cmp eax,3756598411; je user_h26
cmp eax,3756598632; je user_h27
cmp eax,3756599042; je user_h28
cmp eax,3756599349; je user_h29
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
user_h19: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable19; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable19:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram19; cmp eax,0x100000; jb original; user_ram19:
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
user_h20: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable20; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable20:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram20; cmp eax,0x100000; jb original; user_ram20:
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
user_h21: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable21; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable21:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram21; cmp eax,0x100000; jb original; user_ram21:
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
user_h22: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable22; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable22:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram22; cmp eax,0x100000; jb original; user_ram22:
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
user_h23: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable23; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable23:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram23; cmp eax,0x100000; jb original; user_ram23:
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
user_h24: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable24; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable24:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram24; cmp eax,0x100000; jb original; user_ram24:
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
user_h25: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable25; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable25:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram25; cmp eax,0x100000; jb original; user_ram25:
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
user_h26: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable26; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable26:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram26; cmp eax,0x100000; jb original; user_ram26:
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
user_h27: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable27; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable27:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram27; cmp eax,0x100000; jb original; user_ram27:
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
user_h28: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable28; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable28:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram28; cmp eax,0x100000; jb original; user_ram28:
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
user_h29: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz user_fault_absent; mov edx,eax; and edx,7; cmp edx,7; jne original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
mov edx,eax; and edx,7; cmp edx,7; je user_writable29; test eax,1; jz user_fault_absent; cmp edx,5; jne original; test eax,0x200; jnz user_fault_cow; jmp original; user_writable29:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb user_ram29; cmp eax,0x100000; jb original; user_ram29:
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
user_fault_cow: mov dword ptr [ebp+0x64],7; jmp user_fault_dispatch; user_fault_absent: mov dword ptr [ebp+0x64],6; user_fault_dispatch: mov cr2,edi; jmp 283188
driver_entry: lea esi,[ebx+349408]; mov edi,[esi]; mov ecx,256
driver_loop: cmp edi,esi; je original; test ecx,ecx; jz original; dec ecx
mov edx,[edi+0x18]; mov eax,[ebp+0x68]; sub eax,edx; cmp eax,[edi+0x20]; jb driver_found
mov edi,[edi]; jmp driver_loop
driver_found: cmp dword ptr [edi+0x40],1306345; je win32k_found; ntfs_found: cmp word ptr [edi+0x2c],16; jne original; cmp dword ptr [edi+0x40],435609; jne original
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
cmp edi,0x80000000; jae admitted_address_89; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_89:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_89; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_89:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_89; cmp edx,7; je kernel_writable_89; cmp edx,5; jne original; jmp operand_cow_89; supervisor_operand_89: cmp edx,3; je kernel_writable_89; cmp edx,1; jne original; operand_cow_89: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_89:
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
cmp edi,0x80000000; jae admitted_address_90; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_90:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_90; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_90:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_90; cmp edx,7; je kernel_writable_90; cmp edx,5; jne original; jmp operand_cow_90; supervisor_operand_90: cmp edx,3; je kernel_writable_90; cmp edx,1; jne original; operand_cow_90: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_90:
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
cmp edi,0x80000000; jae admitted_address_91; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_91:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_91; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_91:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_91; cmp edx,7; je kernel_writable_91; cmp edx,5; jne original; jmp operand_cow_91; supervisor_operand_91: cmp edx,3; je kernel_writable_91; cmp edx,1; jne original; operand_cow_91: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_91:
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
cmp edi,0x80000000; jae admitted_address_92; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_92:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_92; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_92:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_92; cmp edx,7; je kernel_writable_92; cmp edx,5; jne original; jmp operand_cow_92; supervisor_operand_92: cmp edx,3; je kernel_writable_92; cmp edx,1; jne original; operand_cow_92: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_92:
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
cmp edi,0x80000000; jae admitted_address_93; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_93:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_93; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_93:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_93; cmp edx,7; je kernel_writable_93; cmp edx,5; jne original; jmp operand_cow_93; supervisor_operand_93: cmp edx,3; je kernel_writable_93; cmp edx,1; jne original; operand_cow_93: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_93:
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
cmp edi,0x80000000; jae admitted_address_94; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_94:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_94; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_94:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_94; cmp edx,7; je kernel_writable_94; cmp edx,5; jne original; jmp operand_cow_94; supervisor_operand_94: cmp edx,3; je kernel_writable_94; cmp edx,1; jne original; operand_cow_94: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_94:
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
cmp edi,0x80000000; jae admitted_address_95; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_95:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_95; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_95:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_95; cmp edx,7; je kernel_writable_95; cmp edx,5; jne original; jmp operand_cow_95; supervisor_operand_95: cmp edx,3; je kernel_writable_95; cmp edx,1; jne original; operand_cow_95: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_95:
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
cmp edi,0x80000000; jae admitted_address_96; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_96:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_96; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_96:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_96; cmp edx,7; je kernel_writable_96; cmp edx,5; jne original; jmp operand_cow_96; supervisor_operand_96: cmp edx,3; je kernel_writable_96; cmp edx,1; jne original; operand_cow_96: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_96:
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
cmp edi,0x80000000; jae admitted_address_97; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_97:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_97; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_97:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_97; cmp edx,7; je kernel_writable_97; cmp edx,5; jne original; jmp operand_cow_97; supervisor_operand_97: cmp edx,3; je kernel_writable_97; cmp edx,1; jne original; operand_cow_97: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_97:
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
cmp edi,0x80000000; jae admitted_address_98; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_98:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_98; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_98:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_98; cmp edx,7; je kernel_writable_98; cmp edx,5; jne original; jmp operand_cow_98; supervisor_operand_98: cmp edx,3; je kernel_writable_98; cmp edx,1; jne original; operand_cow_98: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_98:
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
cmp edi,0x80000000; jae admitted_address_99; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_99:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_99; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_99:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_99; cmp edx,7; je kernel_writable_99; cmp edx,5; jne original; jmp operand_cow_99; supervisor_operand_99: cmp edx,3; je kernel_writable_99; cmp edx,1; jne original; operand_cow_99: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_99:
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
cmp edi,0x80000000; jae admitted_address_100; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_100:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_100; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_100:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_100; cmp edx,7; je kernel_writable_100; cmp edx,5; jne original; jmp operand_cow_100; supervisor_operand_100: cmp edx,3; je kernel_writable_100; cmp edx,1; jne original; operand_cow_100: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_100:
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
cmp edi,0x80000000; jae admitted_address_101; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_101:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_101; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_101:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_101; cmp edx,7; je kernel_writable_101; cmp edx,5; jne original; jmp operand_cow_101; supervisor_operand_101: cmp edx,3; je kernel_writable_101; cmp edx,1; jne original; operand_cow_101: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_101:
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
cmp edi,0x80000000; jae admitted_address_102; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_102:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_102; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_102:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_102; cmp edx,7; je kernel_writable_102; cmp edx,5; jne original; jmp operand_cow_102; supervisor_operand_102: cmp edx,3; je kernel_writable_102; cmp edx,1; jne original; operand_cow_102: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_102:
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
cmp edi,0x80000000; jae admitted_address_103; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_103:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_103; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_103:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_103; cmp edx,7; je kernel_writable_103; cmp edx,5; jne original; jmp operand_cow_103; supervisor_operand_103: cmp edx,3; je kernel_writable_103; cmp edx,1; jne original; operand_cow_103: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_103:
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
cmp edi,0x80000000; jae admitted_address_104; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_104:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_104; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_104:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_104; cmp edx,7; je kernel_writable_104; cmp edx,5; jne original; jmp operand_cow_104; supervisor_operand_104: cmp edx,3; je kernel_writable_104; cmp edx,1; jne original; operand_cow_104: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_104:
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
cmp edi,0x80000000; jae admitted_address_105; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_105:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_105; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_105:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_105; cmp edx,7; je kernel_writable_105; cmp edx,5; jne original; jmp operand_cow_105; supervisor_operand_105: cmp edx,3; je kernel_writable_105; cmp edx,1; jne original; operand_cow_105: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_105:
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
cmp edi,0x80000000; jae admitted_address_106; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_106:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_106; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_106:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_106; cmp edx,7; je kernel_writable_106; cmp edx,5; jne original; jmp operand_cow_106; supervisor_operand_106: cmp edx,3; je kernel_writable_106; cmp edx,1; jne original; operand_cow_106: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_106:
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
cmp edi,0x80000000; jae admitted_address_107; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_107:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_107; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_107:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_107; cmp edx,7; je kernel_writable_107; cmp edx,5; jne original; jmp operand_cow_107; supervisor_operand_107: cmp edx,3; je kernel_writable_107; cmp edx,1; jne original; operand_cow_107: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_107:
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
cmp edi,0x80000000; jae admitted_address_108; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_108:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_108; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_108:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_108; cmp edx,7; je kernel_writable_108; cmp edx,5; jne original; jmp operand_cow_108; supervisor_operand_108: cmp edx,3; je kernel_writable_108; cmp edx,1; jne original; operand_cow_108: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_108:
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
cmp edi,0x80000000; jae admitted_address_109; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_109:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_109; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_109:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_109; cmp edx,7; je kernel_writable_109; cmp edx,5; jne original; jmp operand_cow_109; supervisor_operand_109: cmp edx,3; je kernel_writable_109; cmp edx,1; jne original; operand_cow_109: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_109:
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
cmp edi,0x80000000; jae admitted_address_110; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_110:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_110; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_110:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_110; cmp edx,7; je kernel_writable_110; cmp edx,5; jne original; jmp operand_cow_110; supervisor_operand_110: cmp edx,3; je kernel_writable_110; cmp edx,1; jne original; operand_cow_110: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_110:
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
cmp edi,0x80000000; jae admitted_address_111; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_111:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_111; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_111:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_111; cmp edx,7; je kernel_writable_111; cmp edx,5; jne original; jmp operand_cow_111; supervisor_operand_111: cmp edx,3; je kernel_writable_111; cmp edx,1; jne original; operand_cow_111: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_111:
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
cmp edi,0x80000000; jae admitted_address_112; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_112:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_112; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_112:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_112; cmp edx,7; je kernel_writable_112; cmp edx,5; jne original; jmp operand_cow_112; supervisor_operand_112: cmp edx,3; je kernel_writable_112; cmp edx,1; jne original; operand_cow_112: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_112:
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
cmp edi,0x80000000; jae admitted_address_113; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_113:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_113; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_113:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_113; cmp edx,7; je kernel_writable_113; cmp edx,5; jne original; jmp operand_cow_113; supervisor_operand_113: cmp edx,3; je kernel_writable_113; cmp edx,1; jne original; operand_cow_113: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_113:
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
cmp edi,0x80000000; jae admitted_address_114; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_114:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_114; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_114:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_114; cmp edx,7; je kernel_writable_114; cmp edx,5; jne original; jmp operand_cow_114; supervisor_operand_114: cmp edx,3; je kernel_writable_114; cmp edx,1; jne original; operand_cow_114: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_114:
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
cmp edi,0x80000000; jae admitted_address_115; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_115:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_115; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_115:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_115; cmp edx,7; je kernel_writable_115; cmp edx,5; jne original; jmp operand_cow_115; supervisor_operand_115: cmp edx,3; je kernel_writable_115; cmp edx,1; jne original; operand_cow_115: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_115:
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
cmp edi,0x80000000; jae admitted_address_116; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_116:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_116; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_116:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_116; cmp edx,7; je kernel_writable_116; cmp edx,5; jne original; jmp operand_cow_116; supervisor_operand_116: cmp edx,3; je kernel_writable_116; cmp edx,1; jne original; operand_cow_116: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_116:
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
cmp edi,0x80000000; jae admitted_address_117; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_117:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_117; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_117:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_117; cmp edx,7; je kernel_writable_117; cmp edx,5; jne original; jmp operand_cow_117; supervisor_operand_117: cmp edx,3; je kernel_writable_117; cmp edx,1; jne original; operand_cow_117: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_117:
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
cmp edi,0x80000000; jae admitted_address_118; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_118:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_118; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_118:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_118; cmp edx,7; je kernel_writable_118; cmp edx,5; jne original; jmp operand_cow_118; supervisor_operand_118: cmp edx,3; je kernel_writable_118; cmp edx,1; jne original; operand_cow_118: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_118:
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
cmp edi,0x80000000; jae admitted_address_119; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_119:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_119; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_119:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_119; cmp edx,7; je kernel_writable_119; cmp edx,5; jne original; jmp operand_cow_119; supervisor_operand_119: cmp edx,3; je kernel_writable_119; cmp edx,1; jne original; operand_cow_119: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_119:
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
cmp edi,0x80000000; jae admitted_address_120; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_120:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_120; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_120:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_120; cmp edx,7; je kernel_writable_120; cmp edx,5; jne original; jmp operand_cow_120; supervisor_operand_120: cmp edx,3; je kernel_writable_120; cmp edx,1; jne original; operand_cow_120: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_120:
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
cmp edi,0x80000000; jae admitted_address_121; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_121:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_121; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_121:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_121; cmp edx,7; je kernel_writable_121; cmp edx,5; jne original; jmp operand_cow_121; supervisor_operand_121: cmp edx,3; je kernel_writable_121; cmp edx,1; jne original; operand_cow_121: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_121:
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
cmp edi,0x80000000; jae admitted_address_122; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_122:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_122; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_122:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_122; cmp edx,7; je kernel_writable_122; cmp edx,5; jne original; jmp operand_cow_122; supervisor_operand_122: cmp edx,3; je kernel_writable_122; cmp edx,1; jne original; operand_cow_122: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_122:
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
cmp edi,0x80000000; jae admitted_address_123; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_123:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_123; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_123:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_123; cmp edx,7; je kernel_writable_123; cmp edx,5; jne original; jmp operand_cow_123; supervisor_operand_123: cmp edx,3; je kernel_writable_123; cmp edx,1; jne original; operand_cow_123: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_123:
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
cmp edi,0x80000000; jae admitted_address_124; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_124:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_124; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_124:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_124; cmp edx,7; je kernel_writable_124; cmp edx,5; jne original; jmp operand_cow_124; supervisor_operand_124: cmp edx,3; je kernel_writable_124; cmp edx,1; jne original; operand_cow_124: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_124:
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
cmp edi,0x80000000; jae admitted_address_125; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_125:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_125; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_125:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_125; cmp edx,7; je kernel_writable_125; cmp edx,5; jne original; jmp operand_cow_125; supervisor_operand_125: cmp edx,3; je kernel_writable_125; cmp edx,1; jne original; operand_cow_125: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_125:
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
cmp edi,0x80000000; jae admitted_address_126; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_126:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_126; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_126:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_126; cmp edx,7; je kernel_writable_126; cmp edx,5; jne original; jmp operand_cow_126; supervisor_operand_126: cmp edx,3; je kernel_writable_126; cmp edx,1; jne original; operand_cow_126: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_126:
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
cmp edi,0x80000000; jae admitted_address_127; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_127:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_127; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_127:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_127; cmp edx,7; je kernel_writable_127; cmp edx,5; jne original; jmp operand_cow_127; supervisor_operand_127: cmp edx,3; je kernel_writable_127; cmp edx,1; jne original; operand_cow_127: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_127:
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
cmp edi,0x80000000; jae admitted_address_128; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_128:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_128; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_128:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_128; cmp edx,7; je kernel_writable_128; cmp edx,5; jne original; jmp operand_cow_128; supervisor_operand_128: cmp edx,3; je kernel_writable_128; cmp edx,1; jne original; operand_cow_128: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_128:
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
cmp edi,0x80000000; jae admitted_address_129; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_129:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_129; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_129:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_129; cmp edx,7; je kernel_writable_129; cmp edx,5; jne original; jmp operand_cow_129; supervisor_operand_129: cmp edx,3; je kernel_writable_129; cmp edx,1; jne original; operand_cow_129: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_129:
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
cmp edi,0x80000000; jae admitted_address_130; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_130:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_130; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_130:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_130; cmp edx,7; je kernel_writable_130; cmp edx,5; jne original; jmp operand_cow_130; supervisor_operand_130: cmp edx,3; je kernel_writable_130; cmp edx,1; jne original; operand_cow_130: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_130:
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
cmp edi,0x80000000; jae admitted_address_131; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_131:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_131; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_131:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_131; cmp edx,7; je kernel_writable_131; cmp edx,5; jne original; jmp operand_cow_131; supervisor_operand_131: cmp edx,3; je kernel_writable_131; cmp edx,1; jne original; operand_cow_131: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_131:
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
cmp edi,0x80000000; jae admitted_address_132; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_132:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_132; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_132:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_132; cmp edx,7; je kernel_writable_132; cmp edx,5; jne original; jmp operand_cow_132; supervisor_operand_132: cmp edx,3; je kernel_writable_132; cmp edx,1; jne original; operand_cow_132: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_132:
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
cmp edi,0x80000000; jae admitted_address_133; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_133:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_133; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_133:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_133; cmp edx,7; je kernel_writable_133; cmp edx,5; jne original; jmp operand_cow_133; supervisor_operand_133: cmp edx,3; je kernel_writable_133; cmp edx,1; jne original; operand_cow_133: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_133:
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
cmp edi,0x80000000; jae admitted_address_134; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_134:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_134; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_134:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_134; cmp edx,7; je kernel_writable_134; cmp edx,5; jne original; jmp operand_cow_134; supervisor_operand_134: cmp edx,3; je kernel_writable_134; cmp edx,1; jne original; operand_cow_134: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_134:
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
cmp edi,0x80000000; jae admitted_address_135; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_135:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_135; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_135:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_135; cmp edx,7; je kernel_writable_135; cmp edx,5; jne original; jmp operand_cow_135; supervisor_operand_135: cmp edx,3; je kernel_writable_135; cmp edx,1; jne original; operand_cow_135: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_135:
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
cmp edi,0x80000000; jae admitted_address_136; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_136:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_136; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_136:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_136; cmp edx,7; je kernel_writable_136; cmp edx,5; jne original; jmp operand_cow_136; supervisor_operand_136: cmp edx,3; je kernel_writable_136; cmp edx,1; jne original; operand_cow_136: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_136:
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
cmp edi,0x80000000; jae admitted_address_137; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_137:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_137; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_137:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_137; cmp edx,7; je kernel_writable_137; cmp edx,5; jne original; jmp operand_cow_137; supervisor_operand_137: cmp edx,3; je kernel_writable_137; cmp edx,1; jne original; operand_cow_137: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_137:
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
cmp edi,0x80000000; jae admitted_address_138; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_138:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_138; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_138:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_138; cmp edx,7; je kernel_writable_138; cmp edx,5; jne original; jmp operand_cow_138; supervisor_operand_138: cmp edx,3; je kernel_writable_138; cmp edx,1; jne original; operand_cow_138: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_138:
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
cmp edi,0x80000000; jae admitted_address_139; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_139:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_139; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_139:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_139; cmp edx,7; je kernel_writable_139; cmp edx,5; jne original; jmp operand_cow_139; supervisor_operand_139: cmp edx,3; je kernel_writable_139; cmp edx,1; jne original; operand_cow_139: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_139:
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
cmp edi,0x80000000; jae admitted_address_140; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_140:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_140; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_140:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_140; cmp edx,7; je kernel_writable_140; cmp edx,5; jne original; jmp operand_cow_140; supervisor_operand_140: cmp edx,3; je kernel_writable_140; cmp edx,1; jne original; operand_cow_140: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_140:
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
cmp edi,0x80000000; jae admitted_address_141; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_141:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_141; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_141:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_141; cmp edx,7; je kernel_writable_141; cmp edx,5; jne original; jmp operand_cow_141; supervisor_operand_141: cmp edx,3; je kernel_writable_141; cmp edx,1; jne original; operand_cow_141: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_141:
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
cmp edi,0x80000000; jae admitted_address_142; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_142:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_142; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_142:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_142; cmp edx,7; je kernel_writable_142; cmp edx,5; jne original; jmp operand_cow_142; supervisor_operand_142: cmp edx,3; je kernel_writable_142; cmp edx,1; jne original; operand_cow_142: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_142:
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
cmp edi,0x80000000; jae admitted_address_143; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_143:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_143; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_143:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_143; cmp edx,7; je kernel_writable_143; cmp edx,5; jne original; jmp operand_cow_143; supervisor_operand_143: cmp edx,3; je kernel_writable_143; cmp edx,1; jne original; operand_cow_143: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_143:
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
cmp edi,0x80000000; jae admitted_address_144; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_144:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_144; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_144:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_144; cmp edx,7; je kernel_writable_144; cmp edx,5; jne original; jmp operand_cow_144; supervisor_operand_144: cmp edx,3; je kernel_writable_144; cmp edx,1; jne original; operand_cow_144: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_144:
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
cmp edi,0x80000000; jae admitted_address_145; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_145:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_145; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_145:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_145; cmp edx,7; je kernel_writable_145; cmp edx,5; jne original; jmp operand_cow_145; supervisor_operand_145: cmp edx,3; je kernel_writable_145; cmp edx,1; jne original; operand_cow_145: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_145:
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
cmp edi,0x80000000; jae admitted_address_146; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_146:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_146; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_146:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_146; cmp edx,7; je kernel_writable_146; cmp edx,5; jne original; jmp operand_cow_146; supervisor_operand_146: cmp edx,3; je kernel_writable_146; cmp edx,1; jne original; operand_cow_146: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_146:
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
cmp edi,0x80000000; jae admitted_address_147; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_147:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_147; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_147:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_147; cmp edx,7; je kernel_writable_147; cmp edx,5; jne original; jmp operand_cow_147; supervisor_operand_147: cmp edx,3; je kernel_writable_147; cmp edx,1; jne original; operand_cow_147: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_147:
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
cmp edi,0x80000000; jae admitted_address_148; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_148:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_148; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_148:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_148; cmp edx,7; je kernel_writable_148; cmp edx,5; jne original; jmp operand_cow_148; supervisor_operand_148: cmp edx,3; je kernel_writable_148; cmp edx,1; jne original; operand_cow_148: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_148:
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
cmp edi,0x80000000; jae admitted_address_149; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_149:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_149; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_149:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_149; cmp edx,7; je kernel_writable_149; cmp edx,5; jne original; jmp operand_cow_149; supervisor_operand_149: cmp edx,3; je kernel_writable_149; cmp edx,1; jne original; operand_cow_149: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_149:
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
cmp edi,0x80000000; jae admitted_address_150; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_150:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_150; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_150:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_150; cmp edx,7; je kernel_writable_150; cmp edx,5; jne original; jmp operand_cow_150; supervisor_operand_150: cmp edx,3; je kernel_writable_150; cmp edx,1; jne original; operand_cow_150: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_150:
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
win32k_found: cmp word ptr [edi+0x2c],20; jne original; mov esi,[edi+0x30]
mov edx,[esi+0]; or edx,0x00200020; cmp edx,6881399; jne original
mov edx,[esi+4]; or edx,0x00200020; cmp edx,3342446; jne original
mov edx,[esi+8]; or edx,0x00200020; cmp edx,7012402; jne original
mov edx,[esi+12]; or edx,0x00200020; cmp edx,7536686; jne original
mov edx,[esi+16]; or edx,0x00200020; cmp edx,7536761; jne original
cmp eax,104064; je win32k_h0
cmp eax,154643; je win32k_h1
cmp eax,436429; je win32k_h2
cmp eax,436721; je win32k_h3
cmp eax,581123; je win32k_h4
cmp eax,799827; je win32k_h5
cmp eax,799856; je win32k_h6
cmp eax,799892; je win32k_h7
cmp eax,799986; je win32k_h8
cmp eax,800219; je win32k_h9
cmp eax,800415; je win32k_h10
cmp eax,1061583; je win32k_h11
jmp win32k_bswap_lookup
win32k_h0: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_151; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_151:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_151; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_151:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_151; cmp edx,7; je kernel_writable_151; cmp edx,5; jne original; jmp operand_cow_151; supervisor_operand_151: cmp edx,3; je kernel_writable_151; cmp edx,1; jne original; operand_cow_151: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_151:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram0; cmp eax,0x100000; jb original; win32k_ram0:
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
win32k_h1: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_152; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_152:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_152; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_152:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_152; cmp edx,7; je kernel_writable_152; cmp edx,5; jne original; jmp operand_cow_152; supervisor_operand_152: cmp edx,3; je kernel_writable_152; cmp edx,1; jne original; operand_cow_152: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_152:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram1; cmp eax,0x100000; jb original; win32k_ram1:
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
win32k_h2: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_153; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_153:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_153; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_153:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_153; cmp edx,7; je kernel_writable_153; cmp edx,5; jne original; jmp operand_cow_153; supervisor_operand_153: cmp edx,3; je kernel_writable_153; cmp edx,1; jne original; operand_cow_153: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_153:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram2; cmp eax,0x100000; jb original; win32k_ram2:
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
win32k_h3: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_154; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_154:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_154; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_154:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_154; cmp edx,7; je kernel_writable_154; cmp edx,5; jne original; jmp operand_cow_154; supervisor_operand_154: cmp edx,3; je kernel_writable_154; cmp edx,1; jne original; operand_cow_154: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_154:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram3; cmp eax,0x100000; jb original; win32k_ram3:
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
win32k_h4: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_155; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_155:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_155; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_155:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_155; cmp edx,7; je kernel_writable_155; cmp edx,5; jne original; jmp operand_cow_155; supervisor_operand_155: cmp edx,3; je kernel_writable_155; cmp edx,1; jne original; operand_cow_155: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_155:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram4; cmp eax,0x100000; jb original; win32k_ram4:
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
win32k_h5: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_156; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_156:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_156; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_156:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_156; cmp edx,7; je kernel_writable_156; cmp edx,5; jne original; jmp operand_cow_156; supervisor_operand_156: cmp edx,3; je kernel_writable_156; cmp edx,1; jne original; operand_cow_156: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_156:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram5; cmp eax,0x100000; jb original; win32k_ram5:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed5
mov edx,[ebp+60]
mov [edi],edx
jmp win32k_flags5
win32k_failed5: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags5:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
win32k_h6: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_157; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_157:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_157; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_157:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_157; cmp edx,7; je kernel_writable_157; cmp edx,5; jne original; jmp operand_cow_157; supervisor_operand_157: cmp edx,3; je kernel_writable_157; cmp edx,1; jne original; operand_cow_157: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_157:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram6; cmp eax,0x100000; jb original; win32k_ram6:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed6
mov edx,[ebp+60]
mov [edi],edx
jmp win32k_flags6
win32k_failed6: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags6:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
win32k_h7: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_158; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_158:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_158; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_158:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_158; cmp edx,7; je kernel_writable_158; cmp edx,5; jne original; jmp operand_cow_158; supervisor_operand_158: cmp edx,3; je kernel_writable_158; cmp edx,1; jne original; operand_cow_158: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_158:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram7; cmp eax,0x100000; jb original; win32k_ram7:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed7
mov edx,[ebp+60]
mov [edi],edx
jmp win32k_flags7
win32k_failed7: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags7:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 272680
win32k_h8: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_159; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_159:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_159; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_159:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_159; cmp edx,7; je kernel_writable_159; cmp edx,5; jne original; jmp operand_cow_159; supervisor_operand_159: cmp edx,3; je kernel_writable_159; cmp edx,1; jne original; operand_cow_159: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_159:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram8; cmp eax,0x100000; jb original; win32k_ram8:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed8
mov edx,[ebp+92]
mov [edi],edx
jmp win32k_flags8
win32k_failed8: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags8:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
win32k_h9: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_160; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_160:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_160; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_160:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_160; cmp edx,7; je kernel_writable_160; cmp edx,5; jne original; jmp operand_cow_160; supervisor_operand_160: cmp edx,3; je kernel_writable_160; cmp edx,1; jne original; operand_cow_160: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_160:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram9; cmp eax,0x100000; jb original; win32k_ram9:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed9
mov edx,[ebp+92]
mov [edi],edx
jmp win32k_flags9
win32k_failed9: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags9:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
win32k_h10: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_161; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_161:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_161; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_161:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_161; cmp edx,7; je kernel_writable_161; cmp edx,5; jne original; jmp operand_cow_161; supervisor_operand_161: cmp edx,3; je kernel_writable_161; cmp edx,1; jne original; operand_cow_161: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_161:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram10; cmp eax,0x100000; jb original; win32k_ram10:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne win32k_failed10
mov edx,[ebp+92]
mov [edi],edx
jmp win32k_flags10
win32k_failed10: mov eax,[edi]; mov [ebp+0x44],eax
win32k_flags10:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],4
jmp 272680
win32k_h11: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jae admitted_address_162; cmp edi,0x10000; jb original; cmp edi,[ebx+346064]; jae original; admitted_address_162:
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original; cmp edi,0x80000000; jae admitted_pde_162; mov edx,eax; and edx,7; cmp edx,7; jne original; admitted_pde_162:
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edi,0x80000000; jae supervisor_operand_162; cmp edx,7; je kernel_writable_162; cmp edx,5; jne original; jmp operand_cow_162; supervisor_operand_162: cmp edx,3; je kernel_writable_162; cmp edx,1; jne original; operand_cow_162: test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_162:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb win32k_ram11; cmp eax,0x100000; jb original; win32k_ram11:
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
win32k_bswap_lookup:
cmp eax,265848; je win32k_swap0
cmp eax,265850; je win32k_swap1
cmp eax,265883; je win32k_swap2
jmp original
win32k_swap0: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne original; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 272680
win32k_swap1: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne original; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 272680
win32k_swap2: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne original; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 272680
kernel_fault_absent: mov dword ptr [ebp+0x64],2; jmp kernel_fault_dispatch; kernel_fault_cow: mov dword ptr [ebp+0x64],3; kernel_fault_dispatch: mov cr2,edi; jmp 283188
original: test byte ptr [ebp+0x6c],1; jz 277566; jmp 277519