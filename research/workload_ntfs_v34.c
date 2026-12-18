#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
#include <winioctl.h>
__declspec(dllexport) volatile DWORD Nt4PerfState[64];
#ifdef NT4_POLY_DIRECTED
#include "poly_cases_generated_v34.h"
#endif
static BOOL same(const char*a,const char*b) {while(*a&&*b){char x=*a++,y=*b++;if(x>='A'&&x<='Z')x+=32;if(y>='A'&&y<='Z')y+=32;if(x!=y)return FALSE;}return *a==*b;}
static BOOL WINAPI format_cb(DWORD command,DWORD modifier,void*argument) {
    Nt4PerfState[6]++;Nt4PerfState[7]=command;
    if(command==11){Nt4PerfState[8]=1;Nt4PerfState[9]=*(BYTE*)argument;}return TRUE;
}
static DWORD fail(DWORD stage){Nt4PerfState[2]=GetLastError();Nt4PerfState[3]=stage;Nt4PerfState[0]=0x34e0bad0;return 0;}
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
