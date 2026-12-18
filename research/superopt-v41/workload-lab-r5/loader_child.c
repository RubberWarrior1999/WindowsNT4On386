#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* Isolated, fresh process per A/B observation. All memory writes are private
   disposable SEC_IMAGE views; no active system DLL or file is modified. */
static volatile DWORD* Nt4Load40;
typedef BOOL (WINAPI *RECT41)(LPRECT,int,int,int,int);
typedef int (WINAPI *METRIC41)(int);
typedef LONG (WINAPI *CREATESECTION41)(PHANDLE,DWORD,void*,LARGE_INTEGER*,DWORD,DWORD,HANDLE);
typedef LONG (WINAPI *MAPSECTION41)(HANDLE,HANDLE,void**,DWORD,DWORD,LARGE_INTEGER*,DWORD*,DWORD,DWORD,DWORD);
typedef LONG (WINAPI *UNMAPSECTION41)(HANDLE,void*);
static volatile DWORD *row41;static DWORD expected41,kind41;static void*address41;
extern char read41_fault[],read41_resume[],write41_fault[],write41_resume[];
__attribute__((naked)) static void read41(void*p){__asm__ volatile("mov 4(%esp),%eax; .global _read41_fault\n_read41_fault: movb (%eax),%al; .global _read41_resume\n_read41_resume: ret");}
__attribute__((naked)) static void write41(void*p){__asm__ volatile("mov 4(%esp),%eax; .global _write41_fault\n_write41_fault: movb $0x5a,(%eax); .global _write41_resume\n_write41_resume: ret");}
static LONG WINAPI fault41(EXCEPTION_POINTERS*p){
 DWORD ip=kind41==1?(DWORD)write41_fault:(DWORD)read41_fault;
 if(p->ExceptionRecord->ExceptionCode!=expected41||p->ContextRecord->Eip!=ip||p->ExceptionRecord->NumberParameters<2||p->ExceptionRecord->ExceptionInformation[1]!=(DWORD)address41)return EXCEPTION_EXECUTE_HANDLER;
 if(expected41==0xc0000005&&p->ExceptionRecord->ExceptionInformation[0]!=(kind41==1?1:0))return EXCEPTION_EXECUTE_HANDLER;
 row41[12+kind41]++;p->ContextRecord->Eip=kind41==1?(DWORD)write41_resume:(DWORD)read41_resume;return EXCEPTION_CONTINUE_EXECUTION;
}
static DWORD callback41(void){DWORD p;__asm__ volatile("movl %%fs:0x30,%0":"=r"(p));return *(volatile DWORD*)(p+0x2c);}
static RECT41 set41;static METRIC41 metric41;static volatile LONG calls41;
static BOOL function41(void){RECT r;return set41(&r,-7,11,23,41)&&r.left==-7&&r.top==11&&r.right==23&&r.bottom==41&&metric41(0)>0;}
static DWORD WINAPI thread41(void*p){DWORD i;for(i=0;i<128;i++){if(!function41())return 1;InterlockedIncrement(&calls41);}return 0;}
static BOOL private41(const char*name,HMODULE loaded){
 HANDLE file=INVALID_HANDLE_VALUE,section=0;void*a=0,*b=0;DWORD sa=0,sb=0,old=0,tmp=0;LONG status;BOOL ok=FALSE;BYTE before,other,loaded_before;
 HMODULE n=GetModuleHandleA("NTDLL.DLL");CREATESECTION41 create=(CREATESECTION41)GetProcAddress(n,"NtCreateSection");MAPSECTION41 map=(MAPSECTION41)GetProcAddress(n,"NtMapViewOfSection");UNMAPSECTION41 unmap=(UNMAPSECTION41)GetProcAddress(n,"NtUnmapViewOfSection");LPTOP_LEVEL_EXCEPTION_FILTER previous=0;BOOL filtered=FALSE;
 if(!create||!map||!unmap)return FALSE;
 file=CreateFileA(name,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE,0,OPEN_EXISTING,0,0);if(file==INVALID_HANDLE_VALUE)return FALSE;
 status=create(&section,0xf001f,0,0,PAGE_READONLY,0x1000000,file);row41[24]=status;if(status<0)goto done;
 status=map(section,(HANDLE)-1,&a,0,0,0,&sa,1,0,PAGE_READONLY);row41[25]=status;if(status<0)goto done;
 status=map(section,(HANDLE)-1,&b,0,0,0,&sb,1,0,PAGE_READONLY);row41[26]=status;if(status<0)goto done;
 address41=(BYTE*)a+0x22182;before=*(BYTE*)address41;other=*((BYTE*)b+0x22182);loaded_before=*((BYTE*)loaded+0x22182);row41[27]=before;row41[28]=other;row41[29]=loaded_before;
 /* A's loader has already selected LEA on 386; raw SEC_IMAGE views still
    contain IMUL. Compare each observation with its own initial state. */
 if(before!=other)goto done;
 if(!VirtualProtect(address41,1,PAGE_EXECUTE_WRITECOPY,&old))goto done;row41[20]=old;
 *(volatile BYTE*)address41=before^1;
 row41[11]=*((BYTE*)b+0x22182)==before&&*((BYTE*)loaded+0x22182)==loaded_before&&*(BYTE*)address41==(BYTE)(before^1);
 *(volatile BYTE*)address41=before;
 if(!VirtualProtect(address41,1,PAGE_NOACCESS,&tmp))goto done;
 previous=SetUnhandledExceptionFilter(fault41);filtered=TRUE;expected41=0xc0000005;kind41=0;read41(address41);
 if(!VirtualProtect(address41,1,PAGE_READONLY,&tmp))goto done;
 kind41=1;write41(address41);if(*(BYTE*)address41!=before)goto done;
 if(!VirtualProtect(address41,1,PAGE_READONLY|PAGE_GUARD,&tmp))goto done;
 expected41=0x80000001;kind41=2;read41(address41);read41(address41);
 if(!VirtualProtect(address41,1,old,&tmp))goto done;
 row41[21]=tmp;ok=row41[11]&&row41[12]==1&&row41[13]==1&&row41[14]==1;
 done:if(filtered)SetUnhandledExceptionFilter(previous);if(a)unmap((HANDLE)-1,a);if(b)unmap((HANDLE)-1,b);if(section)CloseHandle(section);if(file!=INVALID_HANDLE_VALUE)CloseHandle(file);return ok;
}
static void load40(void){
 DWORD arm=Nt4Load40[8],force=Nt4Load40[9],slot=Nt4Load40[10],i,wait,exitcode;volatile DWORD*r=Nt4Load40+64+slot*48;const char*name=arm?"U40PERF.DLL":"U40OLD.DLL";
 HMODULE h=0;void*hold=0;LARGE_INTEGER a,b,f;MEMORY_BASIC_INFORMATION mbi;HANDLE threads[4];BOOL ok=FALSE;char path[MAX_PATH];DWORD n;
 row41=r;r[0]=0x41000001;r[1]=arm;r[2]=force;r[3]=slot;r[6]=callback41();r[30]=GetCurrentProcessId();
 if(!QueryPerformanceFrequency(&f))goto done;Nt4Load40[3]=f.LowPart;Nt4Load40[4]=f.HighPart;
 n=GetSystemDirectoryA(path,MAX_PATH);if(!n||n>MAX_PATH-18)goto done;path[n]=92;path[n+1]=0;lstrcatA(path,name);
 if(force){hold=VirtualAlloc((void*)0x62000000,0x60000,MEM_RESERVE,PAGE_NOACCESS);if(hold!=(void*)0x62000000)goto done;}
 QueryPerformanceCounter(&a);h=LoadLibraryA(path);r[5]=h?0:GetLastError();QueryPerformanceCounter(&b);b.QuadPart-=a.QuadPart;r[16]=b.LowPart;r[17]=b.HighPart;if(!h)goto done;r[4]=(DWORD)h;r[7]=callback41();
 r[34]=((IMAGE_NT_HEADERS*)((BYTE*)h+((IMAGE_DOS_HEADER*)h)->e_lfanew))->OptionalHeader.SizeOfImage;
 for(i=0;i<0x100000;){if(!VirtualQuery((BYTE*)h+i,&mbi,sizeof(mbi))||mbi.AllocationBase!=h||!mbi.RegionSize)break;r[35]+=mbi.RegionSize;i+=mbi.RegionSize;}
 set41=(RECT41)GetProcAddress(h,"SetRect");metric41=(METRIC41)GetProcAddress(h,"GetSystemMetrics");if(!set41||!metric41)goto done;r[10]=function41();if(!r[10]||!private41(path,h))goto done;
 calls41=0;for(i=0;i<4;i++){threads[i]=CreateThread(0,0,thread41,0,0,0);if(!threads[i])goto done;}
 wait=WaitForMultipleObjects(4,threads,TRUE,30000);if(wait>=4)goto done;
 for(i=0;i<4;i++){if(!GetExitCodeThread(threads[i],&exitcode)||exitcode)goto done;CloseHandle(threads[i]);}r[15]=calls41;if(calls41!=512)goto done;
 QueryPerformanceCounter(&a);ok=FreeLibrary(h);QueryPerformanceCounter(&b);b.QuadPart-=a.QuadPart;r[18]=b.LowPart;r[19]=b.HighPart;h=0;r[8]=callback41();
 if(VirtualQuery((void*)r[8],&mbi,sizeof(mbi))){r[9]=mbi.State;r[22]=mbi.Protect;}
 ok=ok&&GetModuleHandleA(name)==0&&((!force&&r[4]==0x62000000)||(force&&r[4]!=0x62000000));
 done:if(h)FreeLibrary(h);if(hold)VirtualFree(hold,0,MEM_RELEASE);r[0]=ok?0x40aad00d:0x41aabad0;Nt4Load40[0]=r[0];
}

void WINAPI entry(void){HANDLE h=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4User32Lifecycle40");DWORD result;if(!h)ExitProcess(0x40aa0005);Nt4Load40=(volatile DWORD*)MapViewOfFile(h,FILE_MAP_ALL_ACCESS,0,0,8192);if(!Nt4Load40)ExitProcess(0x40aa0006);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);load40();result=Nt4Load40[0]==0x40aad00d?0:0x40aa0007;UnmapViewOfFile((void*)Nt4Load40);CloseHandle(h);ExitProcess(result);}
