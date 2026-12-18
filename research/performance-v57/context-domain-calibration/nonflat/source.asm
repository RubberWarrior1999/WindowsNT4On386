cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x57c10001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    mov dword ptr [0x600800],0x15000;mov dword ptr [0x600804],0x40000;mov dword ptr [0x600808],0x814;
    mov dword ptr [0x60080c],0xdead00;mov dword ptr [0x600810],4;
    mov edi,0x200814;mov eax,0x11110000;mov ecx,8;fill:stosd;inc eax;loop fill;mov dword ptr [0x200834],0x202;
    xor eax,eax;mov edi,0x72000;mov ecx,26;rep stosd;mov ax,48;ltr ax;mov word ptr [0x1e032],0x3000;mov word ptr [0x1e030],0x7f;mov ax,24;mov ds,ax;mov ax,32;mov es,ax;mov ax,40;mov ss,ax;mov esp,0x800;mov ebp,0x814;push 2;popfd;jmp 0x14000;
    
; probe bytes
5589e581eca00000005366b81000668ed0668ed8668ec0bc00f00900c7050400080001000000c705000008000dd0c157f4ebfd