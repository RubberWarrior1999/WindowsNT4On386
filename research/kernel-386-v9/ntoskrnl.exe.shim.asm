cli; call anchor; anchor: pop ebx; sub ebx, 900678
cmp byte ptr fs:[0x138], 3; jne original
cmp byte ptr [ebx+308288], 1; ja original
cmp word ptr [ebp+0x6c],8; je kernel_entry
cmp word ptr [ebp+0x6c],0x1b; jne original; jmp user_entry
kernel_entry: mov eax, [ebp+0x68]; sub eax, ebx
cmp eax,9814; je h0
cmp eax,20535; je h1
cmp eax,20996; je h2
cmp eax,31741; je h3
cmp eax,42475; je h4
cmp eax,45572; je h5
cmp eax,45656; je h6
cmp eax,46200; je h7
cmp eax,54219; je h8
cmp eax,59613; je h9
cmp eax,59671; je h10
cmp eax,59850; je h11
cmp eax,61182; je h12
cmp eax,61249; je h13
cmp eax,62968; je h14
cmp eax,63509; je h15
cmp eax,63626; je h16
cmp eax,63729; je h17
cmp eax,64425; je h18
cmp eax,64489; je h19
cmp eax,64750; je h20
cmp eax,64812; je h21
cmp eax,65219; je h22
cmp eax,65656; je h23
cmp eax,65937; je h24
cmp eax,66351; je h25
cmp eax,66740; je h26
cmp eax,67106; je h27
cmp eax,67286; je h28
cmp eax,67472; je h29
cmp eax,67678; je h30
cmp eax,67887; je h31
cmp eax,68309; je h32
cmp eax,68353; je h33
cmp eax,68396; je h34
cmp eax,68588; je h35
cmp eax,69374; je h36
cmp eax,70791; je h37
cmp eax,70812; je h38
cmp eax,73211; je h39
cmp eax,73562; je h40
cmp eax,80945; je h41
cmp eax,81143; je h42
cmp eax,82465; je h43
cmp eax,82681; je h44
cmp eax,85464; je h45
cmp eax,87285; je h46
cmp eax,87491; je h47
cmp eax,87525; je h48
cmp eax,91848; je h49
cmp eax,92164; je h50
cmp eax,122366; je h51
cmp eax,127149; je h52
cmp eax,130769; je h53
cmp eax,130794; je h54
cmp eax,138106; je h55
cmp eax,139304; je h56
cmp eax,148873; je h57
cmp eax,153340; je h58
cmp eax,168230; je h59
cmp eax,170096; je h60
cmp eax,177522; je h61
cmp eax,179103; je h62
cmp eax,185578; je h63
cmp eax,192856; je h64
cmp eax,193639; je h65
cmp eax,193690; je h66
cmp eax,196765; je h67
cmp eax,196850; je h68
cmp eax,199018; je h69
cmp eax,217805; je h70
cmp eax,218349; je h71
cmp eax,218576; je h72
cmp eax,218680; je h73
cmp eax,218737; je h74
cmp eax,218799; je h75
cmp eax,218836; je h76
cmp eax,223361; je h77
cmp eax,224186; je h78
cmp eax,225367; je h79
cmp eax,226693; je h80
cmp eax,226817; je h81
cmp eax,226954; je h82
cmp eax,227222; je h83
cmp eax,229866; je h84
cmp eax,229884; je h85
cmp eax,230023; je h86
cmp eax,230161; je h87
cmp eax,235477; je h88
cmp eax,254886; je h89
cmp eax,254897; je h90
cmp eax,254909; je h91
cmp eax,254920; je h92
cmp eax,255008; je h93
cmp eax,275072; je h94
cmp eax,343618; je h95
cmp eax,343663; je h96
cmp eax,345233; je h97
cmp eax,350721; je h98
cmp eax,371047; je h99
cmp eax,402733; je h100
cmp eax,405337; je h101
cmp eax,417125; je h102
cmp eax,417340; je h103
cmp eax,418983; je h104
cmp eax,419104; je h105
cmp eax,419295; je h106
cmp eax,419331; je h107
cmp eax,419879; je h108
cmp eax,420233; je h109
cmp eax,420353; je h110
cmp eax,437918; je h111
cmp eax,439711; je h112
cmp eax,440609; je h113
cmp eax,441628; je h114
cmp eax,442770; je h115
cmp eax,444047; je h116
cmp eax,444999; je h117
cmp eax,446108; je h118
cmp eax,446287; je h119
cmp eax,446516; je h120
cmp eax,447242; je h121
cmp eax,447493; je h122
cmp eax,447957; je h123
cmp eax,448182; je h124
cmp eax,449290; je h125
cmp eax,449535; je h126
cmp eax,449947; je h127
cmp eax,450174; je h128
cmp eax,450912; je h129
cmp eax,452157; je h130
cmp eax,452316; je h131
cmp eax,452562; je h132
cmp eax,452704; je h133
cmp eax,454039; je h134
cmp eax,454223; je h135
cmp eax,454422; je h136
cmp eax,454572; je h137
cmp eax,455273; je h138
cmp eax,455304; je h139
cmp eax,455360; je h140
cmp eax,455414; je h141
cmp eax,455472; je h142
cmp eax,455732; je h143
cmp eax,456328; je h144
cmp eax,459624; je h145
cmp eax,460288; je h146
cmp eax,460324; je h147
cmp eax,460684; je h148
cmp eax,461235; je h149
cmp eax,461743; je h150
cmp eax,462075; je h151
cmp eax,462215; je h152
cmp eax,464001; je h153
cmp eax,474683; je h154
cmp eax,476905; je h155
cmp eax,478577; je h156
cmp eax,478765; je h157
cmp eax,478872; je h158
cmp eax,478966; je h159
cmp eax,479246; je h160
cmp eax,479434; je h161
cmp eax,479465; je h162
cmp eax,479832; je h163
cmp eax,488048; je h164
cmp eax,490525; je h165
cmp eax,492220; je h166
cmp eax,494209; je h167
cmp eax,495276; je h168
cmp eax,496057; je h169
cmp eax,497896; je h170
cmp eax,534941; je h171
cmp eax,587861; je h172
cmp eax,588572; je h173
cmp eax,588807; je h174
cmp eax,589327; je h175
cmp eax,589378; je h176
cmp eax,589660; je h177
cmp eax,589711; je h178
cmp eax,602094; je h179
cmp eax,602960; je h180
cmp eax,603014; je h181
cmp eax,618339; je h182
cmp eax,619118; je h183
cmp eax,620119; je h184
cmp eax,620134; je h185
cmp eax,625627; je h186
cmp eax,625651; je h187
cmp eax,625692; je h188
cmp eax,642634; je h189
cmp eax,669391; je h190
cmp eax,669490; je h191
cmp eax,672697; je h192
cmp eax,833541; je h193
cmp eax,846707; je h194
cmp eax,852895; je h195
cmp eax,855132; je h196
cmp eax,865916; je h197
jmp driver_entry
h0: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_0; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_0:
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
add dword ptr [ebp+0x68],3
jmp 260164
h1: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_1; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_1:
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
add dword ptr [ebp+0x68],3
jmp 260164
h2: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_2; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_2:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram2; cmp eax,0x100000; jb original; ram2:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed2
mov edx,[ebp+60]
mov [edi],edx
jmp flags2
failed2: mov eax,[edi]; mov [ebp+0x44],eax
flags2:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h3: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_3; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_3:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram3; cmp eax,0x100000; jb original; ram3:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed3
mov edx,[ebp+60]
mov [edi],edx
jmp flags3
failed3: mov eax,[edi]; mov [ebp+0x44],eax
flags3:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h4: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_4; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_4:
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
add dword ptr [ebp+0x68],3
jmp 260164
h5: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_5; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_5:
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
add dword ptr [ebp+0x68],3
jmp 260164
h6: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_6; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_6:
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
add dword ptr [ebp+0x68],3
jmp 260164
h7: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_7; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_7:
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
add dword ptr [ebp+0x68],3
jmp 260164
h8: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_8; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_8:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram8; cmp eax,0x100000; jb original; ram8:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed8
mov edx,[ebp+60]
mov [edi],edx
jmp flags8
failed8: mov eax,[edi]; mov [ebp+0x44],eax
flags8:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h9: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_9; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_9:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram9; cmp eax,0x100000; jb original; ram9:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed9
mov edx,[ebp+60]
mov [edi],edx
jmp flags9
failed9: mov eax,[edi]; mov [ebp+0x44],eax
flags9:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h10: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_10; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_10:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram10; cmp eax,0x100000; jb original; ram10:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed10
mov edx,[ebp+60]
mov [edi],edx
jmp flags10
failed10: mov eax,[edi]; mov [ebp+0x44],eax
flags10:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h11: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_11; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_11:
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
add dword ptr [ebp+0x68],3
jmp 260164
h12: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_12; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_12:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram12; cmp eax,0x100000; jb original; ram12:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed12
mov edx,[ebp+60]
mov [edi],edx
jmp flags12
failed12: mov eax,[edi]; mov [ebp+0x44],eax
flags12:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h13: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_13; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_13:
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
add dword ptr [ebp+0x68],3
jmp 260164
h14: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_14; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_14:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram14; cmp eax,0x100000; jb original; ram14:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed14
mov edx,[ebp+60]
mov [edi],edx
jmp flags14
failed14: mov eax,[edi]; mov [ebp+0x44],eax
flags14:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h15: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_15; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_15:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram15; cmp eax,0x100000; jb original; ram15:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed15
mov edx,[ebp+60]
mov [edi],edx
jmp flags15
failed15: mov eax,[edi]; mov [ebp+0x44],eax
flags15:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h16: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_16; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_16:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram16; cmp eax,0x100000; jb original; ram16:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed16
mov edx,[ebp+60]
mov [edi],edx
jmp flags16
failed16: mov eax,[edi]; mov [ebp+0x44],eax
flags16:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h17: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_17; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_17:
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
add dword ptr [ebp+0x68],3
jmp 260164
h18: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_18; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_18:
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
add dword ptr [ebp+0x68],3
jmp 260164
h19: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_19; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_19:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram19; cmp eax,0x100000; jb original; ram19:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed19
mov edx,[ebp+60]
mov [edi],edx
jmp flags19
failed19: mov eax,[edi]; mov [ebp+0x44],eax
flags19:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h20: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_20; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_20:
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
add dword ptr [ebp+0x68],3
jmp 260164
h21: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_21; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_21:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram21; cmp eax,0x100000; jb original; ram21:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed21
mov edx,[ebp+60]
mov [edi],edx
jmp flags21
failed21: mov eax,[edi]; mov [ebp+0x44],eax
flags21:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h22: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_22; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_22:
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
add dword ptr [ebp+0x68],3
jmp 260164
h23: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_23; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_23:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram23; cmp eax,0x100000; jb original; ram23:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed23
mov edx,[ebp+60]
mov [edi],edx
jmp flags23
failed23: mov eax,[edi]; mov [ebp+0x44],eax
flags23:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h24: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_24; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_24:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram24; cmp eax,0x100000; jb original; ram24:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed24
mov edx,[ebp+60]
mov [edi],edx
jmp flags24
failed24: mov eax,[edi]; mov [ebp+0x44],eax
flags24:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h25: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_25; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_25:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram25; cmp eax,0x100000; jb original; ram25:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed25
mov edx,[ebp+60]
mov [edi],edx
jmp flags25
failed25: mov eax,[edi]; mov [ebp+0x44],eax
flags25:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h26: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_26; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_26:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram26; cmp eax,0x100000; jb original; ram26:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed26
mov edx,[ebp+60]
mov [edi],edx
jmp flags26
failed26: mov eax,[edi]; mov [ebp+0x44],eax
flags26:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h27: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_27; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_27:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram27; cmp eax,0x100000; jb original; ram27:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed27
mov edx,[ebp+60]
mov [edi],edx
jmp flags27
failed27: mov eax,[edi]; mov [ebp+0x44],eax
flags27:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h28: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_28; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_28:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram28; cmp eax,0x100000; jb original; ram28:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed28
mov edx,[ebp+60]
mov [edi],edx
jmp flags28
failed28: mov eax,[edi]; mov [ebp+0x44],eax
flags28:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h29: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_29; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_29:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram29; cmp eax,0x100000; jb original; ram29:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed29
mov edx,[ebp+60]
mov [edi],edx
jmp flags29
failed29: mov eax,[edi]; mov [ebp+0x44],eax
flags29:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h30: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_30; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_30:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram30; cmp eax,0x100000; jb original; ram30:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed30
mov edx,[ebp+60]
mov [edi],edx
jmp flags30
failed30: mov eax,[edi]; mov [ebp+0x44],eax
flags30:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h31: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_31; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_31:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram31; cmp eax,0x100000; jb original; ram31:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed31
mov edx,[ebp+60]
mov [edi],edx
jmp flags31
failed31: mov eax,[edi]; mov [ebp+0x44],eax
flags31:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h32: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_32; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_32:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram32; cmp eax,0x100000; jb original; ram32:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed32
mov edx,[ebp+60]
mov [edi],edx
jmp flags32
failed32: mov eax,[edi]; mov [ebp+0x44],eax
flags32:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h33: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_33; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_33:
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
add dword ptr [ebp+0x68],3
jmp 260164
h34: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_34; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_34:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram34; cmp eax,0x100000; jb original; ram34:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed34
mov edx,[ebp+60]
mov [edi],edx
jmp flags34
failed34: mov eax,[edi]; mov [ebp+0x44],eax
flags34:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h35: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_35; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_35:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram35; cmp eax,0x100000; jb original; ram35:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed35
mov edx,[ebp+60]
mov [edi],edx
jmp flags35
failed35: mov eax,[edi]; mov [ebp+0x44],eax
flags35:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h36: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_36; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_36:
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
add dword ptr [ebp+0x68],3
jmp 260164
h37: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_37; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_37:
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
add dword ptr [ebp+0x68],3
jmp 260164
h38: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_38; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_38:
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
add dword ptr [ebp+0x68],3
jmp 260164
h39: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_39; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_39:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram39; cmp eax,0x100000; jb original; ram39:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed39
mov edx,[ebp+60]
mov [edi],edx
jmp flags39
failed39: mov eax,[edi]; mov [ebp+0x44],eax
flags39:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h40: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_40; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_40:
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
add dword ptr [ebp+0x68],3
jmp 260164
h41: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_41; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_41:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram41; cmp eax,0x100000; jb original; ram41:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed41
mov edx,[ebp+60]
mov [edi],edx
jmp flags41
failed41: mov eax,[edi]; mov [ebp+0x44],eax
flags41:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h42: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_42; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_42:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram42; cmp eax,0x100000; jb original; ram42:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed42
mov edx,[ebp+60]
mov [edi],edx
jmp flags42
failed42: mov eax,[edi]; mov [ebp+0x44],eax
flags42:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h43: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_43; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_43:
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
add dword ptr [ebp+0x68],3
jmp 260164
h44: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_44; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_44:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram44; cmp eax,0x100000; jb original; ram44:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed44
mov edx,[ebp+60]
mov [edi],edx
jmp flags44
failed44: mov eax,[edi]; mov [ebp+0x44],eax
flags44:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h45: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_45; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_45:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram45; cmp eax,0x100000; jb original; ram45:
cli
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
jmp 260164
h46: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_46; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_46:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram46; cmp eax,0x100000; jb original; ram46:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed46
mov edx,[ebp+60]
mov [edi],edx
jmp flags46
failed46: mov eax,[edi]; mov [ebp+0x44],eax
flags46:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h47: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_47; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_47:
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
add dword ptr [ebp+0x68],3
jmp 260164
h48: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_48; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_48:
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
add dword ptr [ebp+0x68],3
jmp 260164
h49: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_49; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_49:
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
add dword ptr [ebp+0x68],3
jmp 260164
h50: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_50; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_50:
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
add dword ptr [ebp+0x68],3
jmp 260164
h51: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_51; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_51:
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
add dword ptr [ebp+0x68],3
jmp 260164
h52: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h53: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h54: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h55: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_52; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_52:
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
add dword ptr [ebp+0x68],3
jmp 260164
h56: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_53; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_53:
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
add dword ptr [ebp+0x68],3
jmp 260164
h57: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h58: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h59: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h60: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h61: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h62: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h63: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h64: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h65: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h66: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h67: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h68: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h69: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h70: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_54; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_54:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram70; cmp eax,0x100000; jb original; ram70:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed70
mov edx,[ebp+60]
mov [edi],edx
jmp flags70
failed70: mov eax,[edi]; mov [ebp+0x44],eax
flags70:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h71: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_55; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_55:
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
add dword ptr [ebp+0x68],3
jmp 260164
h72: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_56; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_56:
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
add dword ptr [ebp+0x68],3
jmp 260164
h73: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_57; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_57:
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
add dword ptr [ebp+0x68],3
jmp 260164
h74: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_58; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_58:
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
add dword ptr [ebp+0x68],3
jmp 260164
h75: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_59; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_59:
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
add dword ptr [ebp+0x68],3
jmp 260164
h76: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_60; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_60:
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
add dword ptr [ebp+0x68],3
jmp 260164
h77: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_61; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_61:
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
add dword ptr [ebp+0x68],3
jmp 260164
h78: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_62; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_62:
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
add dword ptr [ebp+0x68],3
jmp 260164
h79: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_63; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_63:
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
add dword ptr [ebp+0x68],3
jmp 260164
h80: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_64; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_64:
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
add dword ptr [ebp+0x68],3
jmp 260164
h81: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_65; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_65:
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
add dword ptr [ebp+0x68],3
jmp 260164
h82: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_66; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_66:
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
add dword ptr [ebp+0x68],3
jmp 260164
h83: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_67; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_67:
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
add dword ptr [ebp+0x68],3
jmp 260164
h84: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_68; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_68:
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
add dword ptr [ebp+0x68],3
jmp 260164
h85: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_69; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_69:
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
add dword ptr [ebp+0x68],3
jmp 260164
h86: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_70; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_70:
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
add dword ptr [ebp+0x68],3
jmp 260164
h87: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_71; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_71:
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
add dword ptr [ebp+0x68],3
jmp 260164
h88: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_72; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_72:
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
add dword ptr [ebp+0x68],3
jmp 260164
h89: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_73; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_73:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram89; cmp eax,0x100000; jb original; ram89:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed89
mov edx,[ebp+60]
mov [edi],edx
jmp flags89
failed89: mov eax,[edi]; mov [ebp+0x44],eax
flags89:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h90: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_74; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_74:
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
add dword ptr [ebp+0x68],3
jmp 260164
h91: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_75; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_75:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram91; cmp eax,0x100000; jb original; ram91:
cli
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
jmp 260164
h92: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_76; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_76:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram92; cmp eax,0x100000; jb original; ram92:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed92
mov edx,[ebp+60]
mov [edi],edx
jmp flags92
failed92: mov eax,[edi]; mov [ebp+0x44],eax
flags92:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h93: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_77; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_77:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram93; cmp eax,0x100000; jb original; ram93:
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
add dword ptr [ebp+0x68],3
jmp 260164
h94: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],58; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h95: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_78; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_78:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram95; cmp eax,0x100000; jb original; ram95:
cli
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
jmp 260164
h96: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_79; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_79:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram96; cmp eax,0x100000; jb original; ram96:
cli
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
jmp 260164
h97: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h98: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h99: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_80; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_80:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram99; cmp eax,0x100000; jb original; ram99:
cli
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
jmp 260164
h100: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_81; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_81:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram100; cmp eax,0x100000; jb original; ram100:
cli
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
jmp 260164
h101: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_82; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_82:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram101; cmp eax,0x100000; jb original; ram101:
cli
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
jmp 260164
h102: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_83; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_83:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram102; cmp eax,0x100000; jb original; ram102:
cli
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
jmp 260164
h103: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_84; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_84:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram103; cmp eax,0x100000; jb original; ram103:
cli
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
jmp 260164
h104: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_85; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_85:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram104; cmp eax,0x100000; jb original; ram104:
cli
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
jmp 260164
h105: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_86; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_86:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram105; cmp eax,0x100000; jb original; ram105:
cli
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
jmp 260164
h106: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_87; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_87:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram106; cmp eax,0x100000; jb original; ram106:
cli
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
jmp 260164
h107: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_88; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_88:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram107; cmp eax,0x100000; jb original; ram107:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed107
mov edx,[ebp+60]
mov [edi],edx
jmp flags107
failed107: mov eax,[edi]; mov [ebp+0x44],eax
flags107:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h108: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_89; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_89:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram108; cmp eax,0x100000; jb original; ram108:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed108
mov edx,[ebp+60]
mov [edi],edx
jmp flags108
failed108: mov eax,[edi]; mov [ebp+0x44],eax
flags108:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h109: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_90; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_90:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram109; cmp eax,0x100000; jb original; ram109:
cli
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
jmp 260164
h110: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_91; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_91:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram110; cmp eax,0x100000; jb original; ram110:
cli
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
jmp 260164
h111: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_92; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_92:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram111; cmp eax,0x100000; jb original; ram111:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed111
mov edx,[ebp+60]
mov [edi],edx
jmp flags111
failed111: mov eax,[edi]; mov [ebp+0x44],eax
flags111:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h112: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_93; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_93:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram112; cmp eax,0x100000; jb original; ram112:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed112
mov edx,[ebp+60]
mov [edi],edx
jmp flags112
failed112: mov eax,[edi]; mov [ebp+0x44],eax
flags112:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h113: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_94; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_94:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram113; cmp eax,0x100000; jb original; ram113:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed113
mov edx,[ebp+60]
mov [edi],edx
jmp flags113
failed113: mov eax,[edi]; mov [ebp+0x44],eax
flags113:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h114: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_95; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_95:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram114; cmp eax,0x100000; jb original; ram114:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed114
mov edx,[ebp+60]
mov [edi],edx
jmp flags114
failed114: mov eax,[edi]; mov [ebp+0x44],eax
flags114:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h115: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_96; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_96:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram115; cmp eax,0x100000; jb original; ram115:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed115
mov edx,[ebp+60]
mov [edi],edx
jmp flags115
failed115: mov eax,[edi]; mov [ebp+0x44],eax
flags115:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h116: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_97; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_97:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram116; cmp eax,0x100000; jb original; ram116:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed116
mov edx,[ebp+60]
mov [edi],edx
jmp flags116
failed116: mov eax,[edi]; mov [ebp+0x44],eax
flags116:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h117: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_98; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_98:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram117; cmp eax,0x100000; jb original; ram117:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed117
mov edx,[ebp+60]
mov [edi],edx
jmp flags117
failed117: mov eax,[edi]; mov [ebp+0x44],eax
flags117:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h118: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_99; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_99:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram118; cmp eax,0x100000; jb original; ram118:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed118
mov edx,[ebp+60]
mov [edi],edx
jmp flags118
failed118: mov eax,[edi]; mov [ebp+0x44],eax
flags118:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h119: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_100; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_100:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram119; cmp eax,0x100000; jb original; ram119:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed119
mov edx,[ebp+60]
mov [edi],edx
jmp flags119
failed119: mov eax,[edi]; mov [ebp+0x44],eax
flags119:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h120: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_101; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_101:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram120; cmp eax,0x100000; jb original; ram120:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed120
mov edx,[ebp+60]
mov [edi],edx
jmp flags120
failed120: mov eax,[edi]; mov [ebp+0x44],eax
flags120:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h121: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_102; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_102:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram121; cmp eax,0x100000; jb original; ram121:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed121
mov edx,[ebp+60]
mov [edi],edx
jmp flags121
failed121: mov eax,[edi]; mov [ebp+0x44],eax
flags121:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h122: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_103; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_103:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram122; cmp eax,0x100000; jb original; ram122:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed122
mov edx,[ebp+60]
mov [edi],edx
jmp flags122
failed122: mov eax,[edi]; mov [ebp+0x44],eax
flags122:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h123: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_104; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_104:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram123; cmp eax,0x100000; jb original; ram123:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed123
mov edx,[ebp+60]
mov [edi],edx
jmp flags123
failed123: mov eax,[edi]; mov [ebp+0x44],eax
flags123:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h124: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_105; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_105:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram124; cmp eax,0x100000; jb original; ram124:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed124
mov edx,[ebp+60]
mov [edi],edx
jmp flags124
failed124: mov eax,[edi]; mov [ebp+0x44],eax
flags124:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h125: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_106; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_106:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram125; cmp eax,0x100000; jb original; ram125:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed125
mov edx,[ebp+60]
mov [edi],edx
jmp flags125
failed125: mov eax,[edi]; mov [ebp+0x44],eax
flags125:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h126: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_107; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_107:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram126; cmp eax,0x100000; jb original; ram126:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed126
mov edx,[ebp+60]
mov [edi],edx
jmp flags126
failed126: mov eax,[edi]; mov [ebp+0x44],eax
flags126:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h127: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_108; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_108:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram127; cmp eax,0x100000; jb original; ram127:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed127
mov edx,[ebp+60]
mov [edi],edx
jmp flags127
failed127: mov eax,[edi]; mov [ebp+0x44],eax
flags127:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h128: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_109; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_109:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram128; cmp eax,0x100000; jb original; ram128:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed128
mov edx,[ebp+60]
mov [edi],edx
jmp flags128
failed128: mov eax,[edi]; mov [ebp+0x44],eax
flags128:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h129: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_110; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_110:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram129; cmp eax,0x100000; jb original; ram129:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed129
mov edx,[ebp+60]
mov [edi],edx
jmp flags129
failed129: mov eax,[edi]; mov [ebp+0x44],eax
flags129:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h130: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_111; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_111:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram130; cmp eax,0x100000; jb original; ram130:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed130
mov edx,[ebp+60]
mov [edi],edx
jmp flags130
failed130: mov eax,[edi]; mov [ebp+0x44],eax
flags130:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h131: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_112; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_112:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram131; cmp eax,0x100000; jb original; ram131:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed131
mov edx,[ebp+60]
mov [edi],edx
jmp flags131
failed131: mov eax,[edi]; mov [ebp+0x44],eax
flags131:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h132: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_113; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_113:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram132; cmp eax,0x100000; jb original; ram132:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed132
mov edx,[ebp+60]
mov [edi],edx
jmp flags132
failed132: mov eax,[edi]; mov [ebp+0x44],eax
flags132:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h133: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_114; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_114:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram133; cmp eax,0x100000; jb original; ram133:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed133
mov edx,[ebp+60]
mov [edi],edx
jmp flags133
failed133: mov eax,[edi]; mov [ebp+0x44],eax
flags133:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h134: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_115; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_115:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram134; cmp eax,0x100000; jb original; ram134:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed134
mov edx,[ebp+60]
mov [edi],edx
jmp flags134
failed134: mov eax,[edi]; mov [ebp+0x44],eax
flags134:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h135: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_116; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_116:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram135; cmp eax,0x100000; jb original; ram135:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed135
mov edx,[ebp+60]
mov [edi],edx
jmp flags135
failed135: mov eax,[edi]; mov [ebp+0x44],eax
flags135:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h136: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_117; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_117:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram136; cmp eax,0x100000; jb original; ram136:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed136
mov edx,[ebp+60]
mov [edi],edx
jmp flags136
failed136: mov eax,[edi]; mov [ebp+0x44],eax
flags136:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h137: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_118; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_118:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram137; cmp eax,0x100000; jb original; ram137:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed137
mov edx,[ebp+60]
mov [edi],edx
jmp flags137
failed137: mov eax,[edi]; mov [ebp+0x44],eax
flags137:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h138: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_119; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_119:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram138; cmp eax,0x100000; jb original; ram138:
cli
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
jmp 260164
h139: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_120; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_120:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram139; cmp eax,0x100000; jb original; ram139:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed139
mov edx,[ebp+60]
mov [edi],edx
jmp flags139
failed139: mov eax,[edi]; mov [ebp+0x44],eax
flags139:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h140: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_121; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_121:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram140; cmp eax,0x100000; jb original; ram140:
cli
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
jmp 260164
h141: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_122; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_122:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram141; cmp eax,0x100000; jb original; ram141:
cli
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
jmp 260164
h142: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_123; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_123:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram142; cmp eax,0x100000; jb original; ram142:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed142
mov edx,[ebp+60]
mov [edi],edx
jmp flags142
failed142: mov eax,[edi]; mov [ebp+0x44],eax
flags142:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h143: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_124; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_124:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram143; cmp eax,0x100000; jb original; ram143:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed143
mov edx,[ebp+60]
mov [edi],edx
jmp flags143
failed143: mov eax,[edi]; mov [ebp+0x44],eax
flags143:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h144: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_125; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_125:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram144; cmp eax,0x100000; jb original; ram144:
cli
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
jmp 260164
h145: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_126; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_126:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram145; cmp eax,0x100000; jb original; ram145:
cli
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
jmp 260164
h146: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_127; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_127:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram146; cmp eax,0x100000; jb original; ram146:
cli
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
jmp 260164
h147: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_128; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_128:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram147; cmp eax,0x100000; jb original; ram147:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed147
mov edx,[ebp+60]
mov [edi],edx
jmp flags147
failed147: mov eax,[edi]; mov [ebp+0x44],eax
flags147:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h148: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_129; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_129:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram148; cmp eax,0x100000; jb original; ram148:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed148
mov edx,[ebp+60]
mov [edi],edx
jmp flags148
failed148: mov eax,[edi]; mov [ebp+0x44],eax
flags148:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h149: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_130; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_130:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram149; cmp eax,0x100000; jb original; ram149:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed149
mov edx,[ebp+60]
mov [edi],edx
jmp flags149
failed149: mov eax,[edi]; mov [ebp+0x44],eax
flags149:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h150: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_131; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_131:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram150; cmp eax,0x100000; jb original; ram150:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed150
mov edx,[ebp+60]
mov [edi],edx
jmp flags150
failed150: mov eax,[edi]; mov [ebp+0x44],eax
flags150:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h151: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_132; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_132:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram151; cmp eax,0x100000; jb original; ram151:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed151
mov edx,[ebp+60]
mov [edi],edx
jmp flags151
failed151: mov eax,[edi]; mov [ebp+0x44],eax
flags151:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h152: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_133; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_133:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram152; cmp eax,0x100000; jb original; ram152:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed152
mov edx,[ebp+60]
mov [edi],edx
jmp flags152
failed152: mov eax,[edi]; mov [ebp+0x44],eax
flags152:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h153: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_134; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_134:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram153; cmp eax,0x100000; jb original; ram153:
cli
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
jmp 260164
h154: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_135; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_135:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram154; cmp eax,0x100000; jb original; ram154:
cli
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
jmp 260164
h155: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_136; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_136:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram155; cmp eax,0x100000; jb original; ram155:
cli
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
jmp 260164
h156: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_137; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_137:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram156; cmp eax,0x100000; jb original; ram156:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed156
mov edx,[ebp+60]
mov [edi],edx
jmp flags156
failed156: mov eax,[edi]; mov [ebp+0x44],eax
flags156:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h157: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_138; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_138:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram157; cmp eax,0x100000; jb original; ram157:
cli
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
jmp 260164
h158: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_139; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_139:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram158; cmp eax,0x100000; jb original; ram158:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed158
mov edx,[ebp+60]
mov [edi],edx
jmp flags158
failed158: mov eax,[edi]; mov [ebp+0x44],eax
flags158:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h159: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_140; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_140:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram159; cmp eax,0x100000; jb original; ram159:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed159
mov edx,[ebp+60]
mov [edi],edx
jmp flags159
failed159: mov eax,[edi]; mov [ebp+0x44],eax
flags159:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h160: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_141; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_141:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram160; cmp eax,0x100000; jb original; ram160:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed160
mov edx,[ebp+60]
mov [edi],edx
jmp flags160
failed160: mov eax,[edi]; mov [ebp+0x44],eax
flags160:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h161: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_142; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_142:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram161; cmp eax,0x100000; jb original; ram161:
cli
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
jmp 260164
h162: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_143; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_143:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram162; cmp eax,0x100000; jb original; ram162:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed162
mov edx,[ebp+60]
mov [edi],edx
jmp flags162
failed162: mov eax,[edi]; mov [ebp+0x44],eax
flags162:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h163: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_144; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_144:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram163; cmp eax,0x100000; jb original; ram163:
cli
mov eax,[ebp+0x44]
cmp eax,[edi]
pushfd; pop ecx
jne failed163
mov edx,[ebp+60]
mov [edi],edx
jmp flags163
failed163: mov eax,[edi]; mov [ebp+0x44],eax
flags163:
and ecx,2261
and dword ptr [ebp+0x70],4294965034
or [ebp+0x70],ecx
add dword ptr [ebp+0x68],3
jmp 260164
h164: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_145; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_145:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram164; cmp eax,0x100000; jb original; ram164:
cli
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
jmp 260164
h165: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_146; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_146:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram165; cmp eax,0x100000; jb original; ram165:
cli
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
jmp 260164
h166: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_147; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_147:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram166; cmp eax,0x100000; jb original; ram166:
cli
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
jmp 260164
h167: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_148; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_148:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram167; cmp eax,0x100000; jb original; ram167:
cli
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
jmp 260164
h168: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_149; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_149:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram168; cmp eax,0x100000; jb original; ram168:
cli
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
jmp 260164
h169: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_150; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_150:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram169; cmp eax,0x100000; jb original; ram169:
cli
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
jmp 260164
h170: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_151; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_151:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram170; cmp eax,0x100000; jb original; ram170:
cli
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
jmp 260164
h171: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_152; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_152:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram171; cmp eax,0x100000; jb original; ram171:
cli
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
jmp 260164
h172: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_153; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_153:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram172; cmp eax,0x100000; jb original; ram172:
cli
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
jmp 260164
h173: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_154; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_154:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram173; cmp eax,0x100000; jb original; ram173:
cli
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
jmp 260164
h174: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_155; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_155:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram174; cmp eax,0x100000; jb original; ram174:
cli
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
jmp 260164
h175: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_156; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_156:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram175; cmp eax,0x100000; jb original; ram175:
cli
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
jmp 260164
h176: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_157; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_157:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram176; cmp eax,0x100000; jb original; ram176:
cli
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
jmp 260164
h177: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_158; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_158:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram177; cmp eax,0x100000; jb original; ram177:
cli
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
jmp 260164
h178: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_159; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_159:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram178; cmp eax,0x100000; jb original; ram178:
cli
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
jmp 260164
h179: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_160; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_160:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram179; cmp eax,0x100000; jb original; ram179:
cli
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
jmp 260164
h180: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_161; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_161:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram180; cmp eax,0x100000; jb original; ram180:
cli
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
jmp 260164
h181: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_162; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_162:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram181; cmp eax,0x100000; jb original; ram181:
cli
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
jmp 260164
h182: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_163; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_163:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram182; cmp eax,0x100000; jb original; ram182:
cli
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
jmp 260164
h183: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_164; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_164:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram183; cmp eax,0x100000; jb original; ram183:
cli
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
jmp 260164
h184: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_165; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_165:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram184; cmp eax,0x100000; jb original; ram184:
cli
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
jmp 260164
h185: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_166; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_166:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram185; cmp eax,0x100000; jb original; ram185:
cli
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
jmp 260164
h186: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_167; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_167:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram186; cmp eax,0x100000; jb original; ram186:
cli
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
jmp 260164
h187: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_168; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_168:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram187; cmp eax,0x100000; jb original; ram187:
cli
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
jmp 260164
h188: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_169; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_169:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram188; cmp eax,0x100000; jb original; ram188:
cli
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
jmp 260164
h189: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_170; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_170:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram189; cmp eax,0x100000; jb original; ram189:
cli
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
jmp 260164
h190: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_171; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_171:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram190; cmp eax,0x100000; jb original; ram190:
cli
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
jmp 260164
h191: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_172; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_172:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram191; cmp eax,0x100000; jb original; ram191:
cli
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
jmp 260164
h192: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_173; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_173:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram192; cmp eax,0x100000; jb original; ram192:
cli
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
jmp 260164
h193: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_174; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_174:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram193; cmp eax,0x100000; jb original; ram193:
cli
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
jmp 260164
h194: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h195: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h196: mov esi,[ebp+0x68]
cmp word ptr [esi+0],271; jne original
cmp byte ptr [esi+2],56; jne original
cli
mov eax,cr3
mov cr3,eax
add dword ptr [ebp+0x68],3
jmp 260164
h197: mov esi,[ebp+0x68]
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_175; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_175:
and eax,0xfffff000; cmp eax,0x2000000; jae original
cmp eax,0xa0000; jb ram197; cmp eax,0x100000; jb original; ram197:
cli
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
jmp 260164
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
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h1: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h2: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],1253117936; jne original
cmp byte ptr [esi+4],4; jne original
mov edi,4
mov eax,[ebp+60]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h3: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],72003855; jne original
mov edi,4
mov eax,[ebp+60]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h4: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],1370558448; jne original
cmp byte ptr [esi+4],4; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h5: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],72462607; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h6: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h7: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h8: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h9: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h10: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h11: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h12: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],296816624; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h13: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h14: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h15: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h16: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h17: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h18: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp word ptr [esi+0],49423; jne original
cmp byte ptr [esi+2],1; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h19: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h20: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h21: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h22: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h23: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h24: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h25: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h26: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h27: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h28: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_h29: mov esi,[ebp+0x68]; mov edx,esi; shr edx,22; mov eax,[edx*4+0xc0300000]; mov edx,eax; and edx,5; cmp edx,5; jne original; test eax,0x80; jnz original; mov edx,esi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]; and eax,5; cmp eax,5; jne original
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x10000; jb original; cmp edi,[ebx+330768]; jae original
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
jmp 260164
user_fault_cow: mov dword ptr [ebp+0x64],7; jmp user_fault_dispatch; user_fault_absent: mov dword ptr [ebp+0x64],6; user_fault_dispatch: mov cr2,edi; jmp 270604
driver_entry: lea esi,[ebx+334112]; mov edi,[esi]; mov ecx,256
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
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_176; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_176:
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
jmp 260164
driver_h1: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_177; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_177:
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
jmp 260164
driver_h2: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_178; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_178:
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
jmp 260164
driver_h3: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_179; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_179:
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
jmp 260164
driver_h4: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_180; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_180:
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
jmp 260164
driver_h5: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_181; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_181:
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
jmp 260164
driver_h6: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_182; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_182:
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
jmp 260164
driver_h7: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_183; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_183:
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
jmp 260164
driver_h8: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_184; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_184:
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
jmp 260164
driver_h9: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_185; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_185:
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
jmp 260164
driver_h10: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_186; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_186:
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
jmp 260164
driver_h11: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_187; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_187:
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
jmp 260164
driver_h12: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_188; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_188:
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
jmp 260164
driver_h13: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_189; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_189:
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
jmp 260164
driver_h14: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_190; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_190:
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
jmp 260164
driver_h15: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_191; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_191:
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
jmp 260164
driver_h16: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_192; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_192:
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
jmp 260164
driver_h17: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_193; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_193:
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
jmp 260164
driver_h18: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_194; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_194:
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
jmp 260164
driver_h19: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_195; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_195:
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
jmp 260164
driver_h20: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_196; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_196:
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
jmp 260164
driver_h21: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_197; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_197:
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
jmp 260164
driver_h22: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_198; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_198:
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
jmp 260164
driver_h23: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_199; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_199:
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
jmp 260164
driver_h24: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_200; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_200:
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
jmp 260164
driver_h25: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_201; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_201:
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
jmp 260164
driver_h26: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_202; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_202:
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
jmp 260164
driver_h27: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_203; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_203:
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
jmp 260164
driver_h28: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_204; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_204:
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
jmp 260164
driver_h29: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_205; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_205:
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
jmp 260164
driver_h30: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_206; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_206:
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
jmp 260164
driver_h31: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_207; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_207:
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
jmp 260164
driver_h32: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_208; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_208:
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
jmp 260164
driver_h33: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_209; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_209:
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
jmp 260164
driver_h34: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_210; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_210:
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
jmp 260164
driver_h35: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_211; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_211:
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
jmp 260164
driver_h36: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_212; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_212:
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
jmp 260164
driver_h37: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_213; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_213:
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
jmp 260164
driver_h38: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_214; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_214:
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
jmp 260164
driver_h39: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_215; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_215:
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
jmp 260164
driver_h40: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_216; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_216:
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
jmp 260164
driver_h41: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_217; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_217:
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
jmp 260164
driver_h42: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_218; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_218:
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
jmp 260164
driver_h43: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_219; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_219:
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
jmp 260164
driver_h44: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_220; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_220:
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
jmp 260164
driver_h45: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_221; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_221:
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
jmp 260164
driver_h46: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_222; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_222:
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
jmp 260164
driver_h47: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_223; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_223:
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
jmp 260164
driver_h48: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_224; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_224:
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
jmp 260164
driver_h49: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_225; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_225:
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
jmp 260164
driver_h50: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_226; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_226:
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
jmp 260164
driver_h51: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_227; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_227:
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
jmp 260164
driver_h52: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_228; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_228:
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
jmp 260164
driver_h53: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_229; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_229:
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
jmp 260164
driver_h54: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_230; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_230:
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
jmp 260164
driver_h55: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_231; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_231:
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
jmp 260164
driver_h56: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_232; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_232:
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
jmp 260164
driver_h57: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_233; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_233:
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
jmp 260164
driver_h58: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_234; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_234:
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
jmp 260164
driver_h59: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_235; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_235:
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
jmp 260164
driver_h60: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_236; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_236:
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
jmp 260164
driver_h61: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_237; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_237:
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
jmp 260164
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
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_238; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_238:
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
jmp 260164
win32k_h1: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_239; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_239:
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
jmp 260164
win32k_h2: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_240; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_240:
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
jmp 260164
win32k_h3: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_241; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_241:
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
jmp 260164
win32k_h4: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_242; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_242:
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
jmp 260164
win32k_h5: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_243; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_243:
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
jmp 260164
win32k_h6: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_244; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_244:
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
jmp 260164
win32k_h7: mov esi,[ebp+0x68]
cmp word ptr [esi+0],45327; jne original
cmp byte ptr [esi+2],17; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_245; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_245:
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
jmp 260164
win32k_h8: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_246; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_246:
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
jmp 260164
win32k_h9: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_247; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_247:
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
jmp 260164
win32k_h10: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],72986895; jne original
mov edi,4
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_248; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_248:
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
jmp 260164
win32k_h11: mov esi,[ebp+0x68]
cmp dword ptr [esi+0],29429744; jne original
mov edi,0
mov eax,[ebp+64]
add edi,eax
cmp edi,0x80000000; jb original
mov eax,edi; and eax,0xfff; cmp eax,0xffc; ja original
mov edx,edi; shr edx,22; mov eax,[edx*4+0xc0300000]; test eax,1; jz kernel_fault_absent; test eax,2; jz original
test eax,0x80; jnz original
mov edx,edi; shr edx,10; and edx,0x003ffffc; mov eax,[edx+0xc0000000]
test eax,1; jz kernel_fault_absent; mov edx,eax; and edx,7; cmp edx,3; je kernel_writable_249; cmp edx,1; jne original; test eax,0x200; jnz kernel_fault_cow; jmp original; kernel_writable_249:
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
jmp 260164
win32k_bswap_lookup:
cmp eax,265848; je win32k_swap0
cmp eax,265850; je win32k_swap1
cmp eax,265883; je win32k_swap2
jmp original
win32k_swap0: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne original; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
win32k_swap1: mov esi,[ebp+0x68]; cmp word ptr [esi],51727; jne original; mov eax,[ebp+60]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+60],eax; add dword ptr [ebp+0x68],2; jmp 260164
win32k_swap2: mov esi,[ebp+0x68]; cmp word ptr [esi],51215; jne original; mov eax,[ebp+68]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+68],eax; add dword ptr [ebp+0x68],2; jmp 260164
kernel_fault_absent: mov dword ptr [ebp+0x64],2; jmp kernel_fault_dispatch; kernel_fault_cow: mov dword ptr [ebp+0x64],3; kernel_fault_dispatch: mov cr2,edi; jmp 270604
original: test byte ptr [ebp+0x6c],1; jz 265015; jmp 264969