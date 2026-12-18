/* Real metadata/seek/readback, screen-DC and DOS VGA activity in a private VM. */
static BOOL expanded35(char letter) {
    char name[]="E:\\N35LAB\\D0\\long-metadata-window-00.bin",dir[]="E:\\N35LAB\\D0",parent[]="E:\\N35LAB",pattern[]="E:\\N35LAB\\D0\\*";
    BYTE *a,*b;DWORD i,j,n,written,read;HANDLE h,find;WIN32_FIND_DATAA found;HDC screen,mem;HBITMAP backup;HGDIOBJ prior;int width,height;DWORD checksum=0;
    STARTUPINFOA si;PROCESS_INFORMATION pi;char command[MAX_PATH];char executable[]="\\N35VGA.COM";DWORD syslen;
    Nt4PerfState[1]=8;name[0]=dir[0]=parent[0]=pattern[0]=letter;CreateDirectoryA(parent,0);
    a=HeapAlloc(GetProcessHeap(),0,32768);b=HeapAlloc(GetProcessHeap(),0,32768);if(!a||!b)return FALSE;
    for(i=0;i<4;i++){dir[11]=(char)('0'+i);if(!CreateDirectoryA(dir,0) && GetLastError()!=ERROR_ALREADY_EXISTS)return FALSE;}
    for(i=0;i<32;i++) {
        n=(i&3)==0?512:(i&3)==1?4096:(i&3)==2?16384:32768;name[11]=(char)('0'+(i&3));name[34]=(char)('0'+i/10);name[35]=(char)('0'+i%10);
        for(j=0;j<n;j++)a[j]=(BYTE)(j*31+i*13);
        h=CreateFileA(name,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL|(i&1?FILE_FLAG_WRITE_THROUGH:0),0);if(h==INVALID_HANDLE_VALUE)return FALSE;
        if(!WriteFile(h,a,n,&written,0)||written!=n||!FlushFileBuffers(h))return FALSE;
        if(SetFilePointer(h,n/2,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER)return FALSE;
        for(j=0;j<128;j++)a[n/2+j]^=0x5a;
        if(!WriteFile(h,a+n/2,128,&written,0)||written!=128||!FlushFileBuffers(h)||SetFilePointer(h,0,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER)return FALSE;
        if(!ReadFile(h,b,n,&read,0)||read!=n||GetFileSize(h,0)!=n)return FALSE;CloseHandle(h);
        for(j=0;j<n;j++){if(a[j]!=b[j])return FALSE;checksum=checksum*33+b[j];}Nt4PerfState[25]++;Nt4PerfState[26]+=n;
    }
    for(i=0;i<4;i++) {
        pattern[11]=(char)('0'+i);n=0;find=FindFirstFileA(pattern,&found);if(find==INVALID_HANDLE_VALUE)return FALSE;
        do{if(!(found.dwFileAttributes&FILE_ATTRIBUTE_DIRECTORY))n++;}while(FindNextFileA(find,&found));FindClose(find);if(n!=8)return FALSE;Nt4PerfState[27]+=n;
    }
    for(i=0;i<32;i++){name[11]=(char)('0'+(i&3));name[34]=(char)('0'+i/10);name[35]=(char)('0'+i%10);if(!DeleteFileA(name))return FALSE;}
    for(i=0;i<4;i++){dir[11]=(char)('0'+i);if(!RemoveDirectoryA(dir))return FALSE;}RemoveDirectoryA(parent);HeapFree(GetProcessHeap(),0,a);HeapFree(GetProcessHeap(),0,b);Nt4PerfState[28]=checksum;
    Nt4PerfState[1]=9;screen=GetDC(0);if(!screen)return FALSE;width=GetDeviceCaps(screen,HORZRES);height=GetDeviceCaps(screen,VERTRES);if(width>320)width=320;if(height>200)height=200;
    mem=CreateCompatibleDC(screen);backup=CreateCompatibleBitmap(screen,width,height);if(!mem||!backup)return FALSE;prior=SelectObject(mem,backup);if(!BitBlt(mem,0,0,width,height,screen,0,0,SRCCOPY))return FALSE;
    for(i=0;i<32;i++) {
        if(!PatBlt(screen,0,0,width,height,(i&1)?BLACKNESS:WHITENESS)||!Rectangle(screen,4,4,120,80)||!TextOutA(screen,8,8,"NT4 hardware path profile",25)||!BitBlt(screen,64,32,64,32,screen,0,0,SRCCOPY)||!ScrollDC(screen,1,1,0,0,0,0))return FALSE;
        GdiFlush();if(GetPixel(screen,8,8)==CLR_INVALID)return FALSE;Nt4PerfState[29]++;
    }
    if(!BitBlt(screen,0,0,width,height,mem,0,0,SRCCOPY))return FALSE;GdiFlush();SelectObject(mem,prior);DeleteObject(backup);DeleteDC(mem);ReleaseDC(0,screen);
    /* Reset via the supported display API, then exercise BIOS/port I/O under
       NTVDM. Both remain wholly inside the invisible host desktop. */
    Nt4PerfState[30]=(DWORD)ChangeDisplaySettingsA(0,0);
    if(!vdm_suite35())return FALSE;Nt4PerfState[31]=0x35ddd00d;Nt4PerfState[1]=11;return TRUE;
    for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_SHOW;
    for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;Nt4PerfState[1]=10;
    syslen=GetSystemDirectoryA(command,MAX_PATH);if(!syslen || syslen+sizeof(executable)>MAX_PATH)return FALSE;
    for(i=0;i<sizeof(executable);i++)command[syslen+i]=executable[i];
    if(CreateProcessA(0,command,0,0,FALSE,CREATE_NEW_CONSOLE,0,0,&si,&pi)) {
        DWORD wait=WaitForSingleObject(pi.hProcess,20000),status=0;
        if(wait==WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess,&status))Nt4PerfState[31]=status?0x35030000|status:0x3500d00d;
        else {Nt4PerfState[31]=0x35030001;TerminateProcess(pi.hProcess,0x3503);}
        CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
    } else Nt4PerfState[31]=0x35020000|GetLastError();
    Nt4PerfState[1]=11;return TRUE;
}

