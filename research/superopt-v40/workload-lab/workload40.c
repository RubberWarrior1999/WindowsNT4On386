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
/* Target USER32's modal-dialog layout; every dialog closes itself in guest. */
__declspec(dllexport) volatile DWORD Nt4User36[64] __attribute__((aligned(256)));
static void CALLBACK close36(HWND window,UINT msg,UINT id,DWORD tick) {
    (void)msg;(void)tick;KillTimer(window,id);Nt4User36[3]++;EndDialog(window,IDOK);
}
static LRESULT CALLBACK cbt36(int code,WPARAM wp,LPARAM lp) {
    if(code==HCBT_ACTIVATE){Nt4User36[2]++;if(!SetTimer((HWND)wp,0x3636,30,close36))Nt4User36[4]=GetLastError();}
    return CallNextHookEx(0,code,wp,lp);
}
static BOOL user36(void) {
    DWORD i,j;HHOOK hook;HDESK desktop;static char text[4096];int result;RECT saved,small;BOOL got;
    Nt4User36[0]=0x36000001;
    desktop=OpenDesktopA("Default",0,FALSE,DESKTOP_CREATEWINDOW|DESKTOP_READOBJECTS|DESKTOP_WRITEOBJECTS|DESKTOP_HOOKCONTROL);
    Nt4User36[5]=desktop!=0;if(desktop)Nt4User36[6]=SetThreadDesktop(desktop);
    hook=SetWindowsHookExA(WH_CBT,cbt36,GetModuleHandleA("NT4PERF.DLL"),GetCurrentThreadId());if(!hook){Nt4User36[4]=GetLastError();return FALSE;}
    got=SystemParametersInfoA(SPI_GETWORKAREA,0,&saved,0);Nt4User36[14]=got;
    for(i=0;i<12;i++) {
        DWORD length=(i%4==0)?12:(i%4==1)?512:(i%4==2)?1536:3072;
        if(got){small=saved;if(i>=4){small.right=small.left+320;small.bottom=small.top+((i<8)?160:80);}Nt4User36[15]=SystemParametersInfoA(SPI_SETWORKAREA,0,&small,0);}
        for(j=0;j<length;j++)text[j]=(j%8==7)?'\n':'A'+j%26;text[length]=0;
        Nt4User36[7]=i;result=MessageBoxA(0,text,"NT4 v37 branch-directed layout",MB_OK|((i%3==0)?MB_ICONINFORMATION:(i%3==1)?MB_ICONWARNING:0));
        Nt4User36[8]=result;if(result!=IDOK){if(got)SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);UnhookWindowsHookEx(hook);return FALSE;}Nt4User36[1]++;
    }
    if(got)Nt4User36[16]=SystemParametersInfoA(SPI_SETWORKAREA,0,&saved,0);
    UnhookWindowsHookEx(hook);Nt4User36[0]=0x3600d00d;return TRUE;
}
static BOOL text36(void) {
    STARTUPINFOA si;PROCESS_INFORMATION pi;char path[MAX_PATH],cmd[MAX_PATH+24];const char exe[]="\\NT4VDM35.EXE T";DWORD i,n,code=0;
    n=GetSystemDirectoryA(path,MAX_PATH);if(!n||n>MAX_PATH-24)return FALSE;
    for(i=0;i<n;i++)cmd[i]=path[i];for(i=0;i<sizeof(exe);i++)cmd[n+i]=exe[i];
    for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;si.cb=sizeof(si);si.lpDesktop="winsta0\\default";
    for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
    Nt4User36[10]=CreateProcessA(0,cmd,0,0,FALSE,CREATE_NEW_CONSOLE,0,path,&si,&pi);if(!Nt4User36[10]){Nt4User36[11]=GetLastError();return FALSE;}
    Nt4User36[12]=WaitForSingleObject(pi.hProcess,45000);if(Nt4User36[12]==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x3636);
    GetExitCodeProcess(pi.hProcess,&code);Nt4User36[13]=code;CloseHandle(pi.hThread);CloseHandle(pi.hProcess);return Nt4User36[12]==WAIT_OBJECT_0&&code==0;
}

/* Executes only inside the disposable NT4 VM. No CRT, no visible windows. */
__declspec(dllexport) volatile DWORD Nt4Load40[2048];
static const char* names40[2]={"C:\\WINNT\\SYSTEM32\\U40OLD.DLL","C:\\WINNT\\SYSTEM32\\U40PERF.DLL"};
static const DWORD bases40[2]={0x62000000,0x63000000};
typedef BOOL (WINAPI *RECT40)(LPRECT,int,int,int,int);
typedef int (WINAPI *METRIC40)(int);
static BOOL function40(HMODULE h) {
 RECT r;RECT40 set=(RECT40)GetProcAddress(h,"SetRect");METRIC40 metric=(METRIC40)GetProcAddress(h,"GetSystemMetrics");
 if(!set||!metric)return FALSE;
 return set(&r,-7,11,23,41)&&r.left==-7&&r.top==11&&r.right==23&&r.bottom==41&&metric(SM_CXSCREEN)==GetSystemMetrics(SM_CXSCREEN);
}
typedef struct {DWORD variant;HANDLE start,ready,release;HMODULE module;DWORD ok,error,freed;} JOB40;
static DWORD WINAPI concurrent40(void*p) {
 JOB40*j=(JOB40*)p;WaitForSingleObject(j->start,30000);j->module=LoadLibraryA(names40[j->variant]);j->error=GetLastError();j->ok=j->module&&function40(j->module);SetEvent(j->ready);WaitForSingleObject(j->release,30000);if(j->module)j->freed=FreeLibrary(j->module);return 0;
}
static void load40(void) {
 DWORD v,force,round,row=0,i;LARGE_INTEGER a,b,f;MEMORY_BASIC_INFORMATION mbi;HMODULE h;void*hold;BOOL ok,freed;static JOB40 jobs[2];HANDLE threads[2],ready[2],start,release;
 Nt4Load40[0]=0x40aa0001;Nt4Load40[1]=0;ok=QueryPerformanceFrequency(&f);Nt4Load40[2]=ok;Nt4Load40[3]=f.LowPart;Nt4Load40[4]=f.HighPart;
 if(!ok){Nt4Load40[0]=0x40aabad0;return;}
 for(round=0;round<2;round++)for(v=0;v<2;v++)for(force=0;force<2;force++) {
   volatile DWORD*r=Nt4Load40+64+row*32;Nt4Load40[5]=row;r[0]=0x40aa0002;r[1]=v;r[2]=force;r[3]=round;
   hold=force?VirtualAlloc((void*)bases40[v],0x60000,MEM_RESERVE,PAGE_NOACCESS):0;r[16]=(DWORD)hold;
   if(force&&hold!=(void*)bases40[v]){r[5]=GetLastError();r[0]=0x40aabad1;row++;continue;}
   QueryPerformanceCounter(&a);h=LoadLibraryA(names40[v]);r[5]=h?0:GetLastError();QueryPerformanceCounter(&b);r[4]=(DWORD)h;b.QuadPart-=a.QuadPart;r[7]=b.LowPart;r[8]=b.HighPart;
   if(h){r[6]=(DWORD)h;r[13]=function40(h);if(VirtualQuery((BYTE*)h+0x22182,&mbi,sizeof(mbi)))r[15]=mbi.Protect;
     QueryPerformanceCounter(&a);freed=FreeLibrary(h);QueryPerformanceCounter(&b);b.QuadPart-=a.QuadPart;r[9]=b.LowPart;r[10]=b.HighPart;
     r[14]=freed&&GetModuleHandleA(v?"U40PERF.DLL":"U40OLD.DLL")==0;
   }
   if(hold)VirtualFree(hold,0,MEM_RELEASE);
   r[0]=h&&r[13]&&r[14]&&((!force&&r[6]==bases40[v])||(force&&r[6]!=bases40[v]))?0x40aad00d:0x40aabad0;
   if(r[0]==0x40aad00d)Nt4Load40[1]++;row++;
 }
 Nt4Load40[6]=row;
 /* Actual loader locking/reference-count stress, not raw concurrent DllMain. */
 for(v=0;v<2;v++) {
   start=CreateEventA(0,TRUE,FALSE,0);release=CreateEventA(0,TRUE,FALSE,0);
   for(i=0;i<2;i++){jobs[i].variant=v;jobs[i].start=start;jobs[i].release=release;jobs[i].ready=ready[i]=CreateEventA(0,TRUE,FALSE,0);jobs[i].module=0;jobs[i].ok=jobs[i].error=jobs[i].freed=0;threads[i]=CreateThread(0,0,concurrent40,&jobs[i],0,0);}
   if(!start||!release||!ready[0]||!ready[1]||!threads[0]||!threads[1]){Nt4Load40[0]=0x40aabad2;return;}
   SetEvent(start);Nt4Load40[16+v*8]=WaitForMultipleObjects(2,ready,TRUE,30000);Nt4Load40[17+v*8]=(DWORD)jobs[0].module;Nt4Load40[18+v*8]=(DWORD)jobs[1].module;
   Nt4Load40[19+v*8]=jobs[0].ok&&jobs[1].ok&&jobs[0].module==jobs[1].module;
   SetEvent(release);Nt4Load40[20+v*8]=WaitForMultipleObjects(2,threads,TRUE,30000);
   if(Nt4Load40[20+v*8]!=WAIT_OBJECT_0){Nt4Load40[0]=0x40aabad3;return;}
   Nt4Load40[21+v*8]=jobs[0].freed&&jobs[1].freed&&GetModuleHandleA(v?"U40PERF.DLL":"U40OLD.DLL")==0;
   for(i=0;i<2;i++){CloseHandle(threads[i]);CloseHandle(ready[i]);}CloseHandle(start);CloseHandle(release);
 }
 SetLastError(0);h=LoadLibraryA("C:\\WINNT\\SYSTEM32\\U40BAD.DLL");Nt4Load40[8]=(DWORD)h;Nt4Load40[9]=GetLastError();if(h)FreeLibrary(h);
 Nt4Load40[0]=Nt4Load40[1]==8&&Nt4Load40[19]&&Nt4Load40[21]&&Nt4Load40[27]&&Nt4Load40[29]&&!Nt4Load40[8]&&Nt4Load40[9]?0x40aad00d:0x40aabad0;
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
    if(!user36())return fail(60);
    if(!text36())return fail(61);
    load40();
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
