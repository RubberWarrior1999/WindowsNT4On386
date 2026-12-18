#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* Executes only inside the disposable NT4 VM. No CRT, no visible windows. */
static volatile DWORD* Nt4Load40;
static const char* names40[2]={"U40OLD.DLL","U40PERF.DLL"};
static const DWORD bases40[2]={0x62000000,0x63000000};
typedef BOOL (WINAPI *RECT40)(LPRECT,int,int,int,int);
typedef int (WINAPI *METRIC40)(int);
static BOOL function40(HMODULE h) {
 RECT r;RECT40 set=(RECT40)GetProcAddress(h,"SetRect");METRIC40 metric=(METRIC40)GetProcAddress(h,"GetSystemMetrics");
 if(!set||!metric)return FALSE;
 return set(&r,-7,11,23,41)&&r.left==-7&&r.top==11&&r.right==23&&r.bottom==41&&metric(SM_CXSCREEN)>0;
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
   SetEvent(start);Nt4Load40[16+v*8]=WaitForMultipleObjects(2,ready,TRUE,30000);if(Nt4Load40[16+v*8]>=WAIT_OBJECT_0+2){SetEvent(release);Nt4Load40[0]=0x40aabad6;return;}Nt4Load40[17+v*8]=(DWORD)jobs[0].module;Nt4Load40[18+v*8]=(DWORD)jobs[1].module;
   Nt4Load40[19+v*8]=jobs[0].ok&&jobs[1].ok&&jobs[0].module==jobs[1].module;
   SetEvent(release);Nt4Load40[20+v*8]=WaitForMultipleObjects(2,threads,TRUE,30000);
   if(Nt4Load40[20+v*8]>=WAIT_OBJECT_0+2){Nt4Load40[0]=0x40aabad3;return;}
   Nt4Load40[21+v*8]=jobs[0].freed&&jobs[1].freed&&GetModuleHandleA(v?"U40PERF.DLL":"U40OLD.DLL")==0;
   for(i=0;i<2;i++){CloseHandle(threads[i]);CloseHandle(ready[i]);}CloseHandle(start);CloseHandle(release);
 }
 SetLastError(0);h=LoadLibraryA("U40BAD.DLL");Nt4Load40[8]=(DWORD)h;Nt4Load40[9]=GetLastError();if(h)FreeLibrary(h);
 Nt4Load40[0]=Nt4Load40[1]==8&&Nt4Load40[19]&&Nt4Load40[21]&&Nt4Load40[27]&&Nt4Load40[29]&&!Nt4Load40[8]&&Nt4Load40[9]==ERROR_BAD_EXE_FORMAT?0x40aad00d:0x40aabad0;
}

void WINAPI entry(void){HANDLE h=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4User32Lifecycle40");DWORD result;if(!h)ExitProcess(0x40aa0005);Nt4Load40=(volatile DWORD*)MapViewOfFile(h,FILE_MAP_ALL_ACCESS,0,0,8192);if(!Nt4Load40)ExitProcess(0x40aa0006);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);load40();result=Nt4Load40[0]==0x40aad00d?0:0x40aa0007;UnmapViewOfFile((void*)Nt4Load40);CloseHandle(h);ExitProcess(result);}
