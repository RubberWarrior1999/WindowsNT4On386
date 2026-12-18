#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
#include <winioctl.h>
__declspec(dllexport) volatile DWORD Nt4PerfState[64] __attribute__((aligned(256)));
#ifdef NT4_POLY_DIRECTED
#include "poly_cases_generated_v34.h"
#endif
static BOOL same(const char*a,const char*b) {while(*a&&*b){char x=*a++,y=*b++;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return FALSE;}return *a==*b;}
static BOOL WINAPI format_cb(DWORD command,DWORD modifier,void*argument) {
    Nt4PerfState[6]++;Nt4PerfState[7]=command;
    if(command==11){Nt4PerfState[8]=1;Nt4PerfState[9]=*(BYTE*)argument;}return TRUE;
}
static DWORD fail(DWORD stage){Nt4PerfState[2]=GetLastError();Nt4PerfState[3]=stage;Nt4PerfState[0]=0x34e0bad0;return 0;}
__declspec(dllexport) volatile DWORD Nt4VdmState[128] __attribute__((aligned(256)));
static BOOL vdm_suite35(void) {
    char system[MAX_PATH],command[MAX_PATH+32],log[MAX_PATH+32];const char exe[]="\\NT4VDM35.EXE ";const char report[]="\\N35SHIMT.LOG";const char modes[]="TGF";
    STARTUPINFOA si;PROCESS_INFORMATION pi;HDESK desktop;DWORD i,j,n,read,values[32];HANDLE h;
    Nt4VdmState[0]=0x35dd0001;n=GetSystemDirectoryA(system,MAX_PATH);if(!n||n>MAX_PATH-32)return FALSE;
    desktop=OpenDesktopA("Default",0,FALSE,DESKTOP_CREATEWINDOW|DESKTOP_READOBJECTS|DESKTOP_WRITEOBJECTS);Nt4VdmState[1]=desktop!=0;
    if(desktop){Nt4VdmState[2]=SetThreadDesktop(desktop);Nt4VdmState[3]=GetLastError();}
    for(j=0;j<3;j++){
        for(i=0;i<n;i++){command[i]=system[i];log[i]=system[i];}for(i=0;i<sizeof(exe);i++)command[n+i]=exe[i];command[n+sizeof(exe)-1]=modes[j];command[n+sizeof(exe)]=0;
        for(i=0;i<sizeof(report);i++)log[n+i]=report[i];log[n+8]=modes[j];DeleteFileA(log);
        for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.lpDesktop="winsta0\\default";si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_SHOW;
        for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
        Nt4VdmState[4]=j;Nt4VdmState[5]=CreateProcessA(0,command,0,0,FALSE,CREATE_NEW_CONSOLE,0,system,&si,&pi);Nt4VdmState[6]=GetLastError();
        if(Nt4VdmState[5]){DWORD wait=WaitForSingleObject(pi.hProcess,45000);Nt4VdmState[7]=wait;if(wait==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x3536);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}
        h=CreateFileA(log,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);
        if(h!=INVALID_HANDLE_VALUE){if(ReadFile(h,values,sizeof(values),&read,0)&&read==sizeof(values))for(i=0;i<32;i++)Nt4VdmState[16+j*32+i]=values[i];CloseHandle(h);}
    }
    for(i=0;i<128;i++)Nt4VdmState[i]=Nt4VdmState[i];Nt4VdmState[0]=0x35ddd00d;return TRUE;
}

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


static DWORD WINAPI worker(void*unused) {
    char physical[]="\\\\.\\PhysicalDrive2",device[256],drive[]="C:",volume[]="C:\\",path[]="C:\\NT4LAB\\F000.DAT",renamed[]="C:\\NT4LAB\\R000.DAT",dir[]="C:\\NT4LAB";
    char fs[32],label[32];WCHAR rootW[4]={0,':',0,0};DWORD got=0;BYTE mbr[512];DISK_GEOMETRY geometry;
    HANDLE h;HMODULE f;void (WINAPI *format)(WCHAR*,DWORD,WCHAR*,WCHAR*,BOOLEAN,DWORD,BOOL(WINAPI*)(DWORD,DWORD,void*));
    BYTE *buffer,*readback;HDC dc;HBITMAP bitmap;HGDIOBJ old;HWND window;RECT scroll={0,0,240,120};POLYTEXTW texts[2];DWORD i,j,done;
    (void)unused;Nt4PerfState[0]=0x34e00001;Sleep(15000);Nt4PerfState[1]=1;
    h=CreateFileA(physical,GENERIC_READ|GENERIC_WRITE,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);
    if(h==INVALID_HANDLE_VALUE)return fail(1);
    if(!DeviceIoControl(h,IOCTL_DISK_GET_DRIVE_GEOMETRY,0,0,&geometry,sizeof(geometry),&got,0)){CloseHandle(h);return fail(2);}
    Nt4PerfState[20]=geometry.Cylinders.LowPart;Nt4PerfState[21]=geometry.TracksPerCylinder;Nt4PerfState[22]=geometry.SectorsPerTrack;Nt4PerfState[23]=geometry.BytesPerSector;
    if(geometry.Cylinders.HighPart || !geometry.Cylinders.LowPart || geometry.Cylinders.LowPart>65535 || !geometry.TracksPerCylinder || geometry.TracksPerCylinder>256 || !geometry.SectorsPerTrack || geometry.SectorsPerTrack>128 || geometry.BytesPerSector!=512 || geometry.Cylinders.LowPart*geometry.TracksPerCylinder*geometry.SectorsPerTrack!=258048){CloseHandle(h);SetLastError(0x3401);return fail(3);}
    if(!ReadFile(h,mbr,512,&got,0)||got!=512){CloseHandle(h);return fail(4);}CloseHandle(h);
    if(*(DWORD*)(mbr+440)!=0x3434544e || mbr[450]!=7 || *(DWORD*)(mbr+454)!=63 || *(DWORD*)(mbr+458)!=257985 || mbr[510]!=0x55 || mbr[511]!=0xaa){SetLastError(0x3402);return fail(5);}
    for(drive[0]='C';drive[0]<='Z';drive[0]++)if(QueryDosDeviceA(drive,device,sizeof(device)) && same(device,"\\Device\\Harddisk2\\Partition1"))break;
    if(drive[0]>'Z'){SetLastError(0x3403);return fail(6);}Nt4PerfState[4]=drive[0];rootW[0]=drive[0];volume[0]=drive[0];
    fs[0]=label[0]=0;
    if(GetVolumeInformationA(volume,label,sizeof(label),0,0,0,fs,sizeof(fs)) && same(fs,"NTFS")) {
        if(!same(label,"NT4PERF")){SetLastError(0x3404);return fail(7);}Nt4PerfState[10]=1;
    } else {
        f=LoadLibraryA("FMIFS.DLL");if(!f)return fail(8);format=(void*)GetProcAddress(f,"FormatEx");if(!format)return fail(9);
        Nt4PerfState[1]=2;format(rootW,12,L"NTFS",L"NT4PERF",TRUE,0,format_cb);
        if(!Nt4PerfState[8]||!Nt4PerfState[9]){SetLastError(0x3405);return fail(10);}Nt4PerfState[10]=1;
    }
    if(!GetVolumeInformationA(volume,label,sizeof(label),0,0,0,fs,sizeof(fs))||!same(fs,"NTFS")){SetLastError(0x3406);return fail(11);}
    path[0]=renamed[0]=dir[0]=drive[0];CreateDirectoryA(dir,0);
    buffer=HeapAlloc(GetProcessHeap(),0,32768);readback=HeapAlloc(GetProcessHeap(),0,32768);if(!buffer||!readback)return fail(12);
    Nt4PerfState[1]=3;
    for(i=0;i<32;i++) {
        path[11]=(char)('0'+i/10);path[12]=(char)('0'+i%10);renamed[11]=path[11];renamed[12]=path[12];
        for(j=0;j<32768;j++)buffer[j]=(BYTE)(j*17+i*29);
        h=CreateFileA(path,GENERIC_READ|GENERIC_WRITE,0,0,CREATE_ALWAYS,FILE_ATTRIBUTE_NORMAL,0);if(h==INVALID_HANDLE_VALUE)return fail(13);
        if(!WriteFile(h,buffer,32768,&done,0)||done!=32768||!FlushFileBuffers(h)){CloseHandle(h);return fail(14);}
        if(SetFilePointer(h,0,0,FILE_BEGIN)==INVALID_SET_FILE_POINTER){CloseHandle(h);return fail(15);}
        if(!ReadFile(h,readback,32768,&done,0)||done!=32768){CloseHandle(h);return fail(16);}CloseHandle(h);
        for(j=0;j<32768;j++){if(buffer[j]!=readback[j]){SetLastError(0x3407);return fail(17);}Nt4PerfState[13]=Nt4PerfState[13]*33+readback[j];}
        DeleteFileA(renamed);if(!MoveFileA(path,renamed)||!DeleteFileA(renamed))return fail(18);Nt4PerfState[11]++;Nt4PerfState[12]+=32768;
    }
    HeapFree(GetProcessHeap(),0,buffer);HeapFree(GetProcessHeap(),0,readback);RemoveDirectoryA(dir);Nt4PerfState[1]=4;
    dc=CreateCompatibleDC(0);if(!dc)return fail(19);bitmap=CreateBitmap(256,128,1,1,0);if(!bitmap)return fail(20);old=SelectObject(dc,bitmap);
    window=CreateWindowExA(0,"STATIC","NT4 offscreen performance",WS_POPUP,-2048,-2048,256,128,0,0,GetModuleHandleA(0),0);if(!window)return fail(21);
    texts[0].x=4;texts[0].y=4;texts[0].n=7;texts[0].lpstr=L"NT4 SSA";texts[0].uiFlags=0;texts[0].rcl=scroll;texts[0].pdx=0;
    texts[1].x=4;texts[1].y=40;texts[1].n=12;texts[1].lpstr=L"PolyTextOutW";texts[1].uiFlags=0;texts[1].rcl=scroll;texts[1].pdx=0;
    for(i=0;i<64;i++) {
        if(!Rectangle(dc,1,1,120,90)||!Ellipse(dc,8,8,100,60)||!TextOutA(dc,4,4,"NT4 affine SSA profiling",24)||!BitBlt(dc,16,16,64,32,dc,0,0,SRCCOPY)||!StretchBlt(dc,0,0,96,48,dc,0,0,64,32,SRCCOPY))return fail(22);
        if(!PolyTextOutW(dc,texts,2))return fail(26);Nt4PerfState[15]++;
        if(!ScrollDC(dc,1,1,&scroll,0,0,0))return fail(23);
        if(ScrollWindowEx(window,1,1,&scroll,0,0,0,SW_INVALIDATE)==ERROR)return fail(24);
        if(!MoveWindow(window,-2048+(i&1),-2048,256,128,FALSE))return fail(25);Nt4PerfState[14]++;
    }
    DestroyWindow(window);SelectObject(dc,old);DeleteObject(bitmap);DeleteDC(dc);Nt4PerfState[1]=5;
#ifdef NT4_POLY_DIRECTED
    if(!poly_directed())return fail(40);
#endif
    if(!expanded35(drive[0]))return fail(50);
    Nt4PerfState[0]=0x34e0d00d;
    for(;;){Nt4PerfState[16]++;
#ifdef NT4_POLY_DIRECTED
        for(i=0;i<P34_PARAM_CASES;i++)Nt4PolyCases[i].marker=Nt4PolyCases[i].marker;
#endif
        Sleep(250);}return 0;
}
BOOL WINAPI DllMain(HINSTANCE instance,DWORD reason,void*reserved) {
    HANDLE h;(void)instance;(void)reserved;if(reason==DLL_PROCESS_ATTACH){h=CreateThread(0,0,worker,0,0,0);if(h)CloseHandle(h);else fail(0);}return TRUE;
}
