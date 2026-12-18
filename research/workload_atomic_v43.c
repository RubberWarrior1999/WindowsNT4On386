#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
#include "v43_generated.h"
static volatile DWORD*S;
typedef LONG(WINAPI* unary)(volatile LONG*);
typedef LONG(WINAPI* binary)(volatile LONG*,LONG);
typedef LONG(WINAPI* ternary)(volatile LONG*,LONG,LONG);
static unary inc43,dec43;static binary add43,exchange43;static ternary cas43;
static ternary baselinecas43;static volatile DWORD old_tail43 __attribute__((used));
static __attribute__((naked,noinline)) LONG WINAPI old_exchange_entry(volatile LONG*p,LONG value){__asm__ volatile("movl 4(%esp),%ecx;movl 8(%esp),%edx;jmp *_old_tail43");}
static volatile LONG word43,count43,lock43;
typedef DWORD(*operation)(volatile LONG*);
static __attribute__((noinline)) DWORD udadd(volatile LONG*p){add43(p,1);return 0;}
static __attribute__((noinline)) DWORD nativeadd(volatile LONG*p){__asm__ volatile("movl $1,%%eax;lock addl %%eax,(%%edx)"::"d"(p):"eax","memory","cc");return 0;}
static __attribute__((noinline)) DWORD immediateadd(volatile LONG*p){__asm__ volatile("lock addl $1,(%%edx)"::"d"(p):"memory","cc");return 0;}
static __attribute__((noinline)) DWORD helperadd(volatile LONG*p){add43(p,1);return 0;}
static __attribute__((noinline)) DWORD udcas(volatile LONG*p){LONG expected=*p,old;do{old=baselinecas43(p,expected+1,expected);if(old==expected)return old;expected=old;}while(1);}
static __attribute__((noinline)) DWORD helpercas(volatile LONG*p){LONG expected=*p,old;do{old=cas43(p,expected+1,expected);if(old==expected)return old;expected=old;}while(1);}
static __attribute__((noinline)) DWORD udexchange(volatile LONG*p){return old_exchange_entry(p,1);}
static __attribute__((noinline)) DWORD nativeexchange(volatile LONG*p){DWORD old;__asm__ volatile("movl $1,%%eax;xchgl %%eax,(%%edx)":"=a"(old):"d"(p):"memory","cc");return old;}
static __attribute__((noinline)) DWORD helperexchange(volatile LONG*p){return exchange43(p,1);}
static __attribute__((noinline)) DWORD empty43(volatile LONG*p){__asm__ volatile(""::"r"(p):"memory");return 0;}
static __attribute__((noinline)) DWORD udincwindow(volatile LONG*p){inc43(p);return 0;}
static __attribute__((noinline)) DWORD nativeincwindow(volatile LONG*p){__asm__ volatile("movl $1,%%eax;.byte 0xf0,0x83,0x41,0x00,0x01"::"c"(p):"eax","memory","cc");return 0;}
static __attribute__((noinline)) DWORD uddecwindow(volatile LONG*p){dec43(p);return 0;}
static __attribute__((noinline)) DWORD nativedecwindow(volatile LONG*p){__asm__ volatile("movl $-1,%%eax;.byte 0xf0,0xff,0x4c,0x21,0x00"::"c"(p):"eax","memory","cc");return 0;}
static DWORD WINAPI concurrent43(void*arg){DWORD i;for(i=0;i<1024;i++){add43(&word43,1);helpercas(&word43);inc43(&count43);dec43(&count43);exchange43(&lock43,(LONG)arg);}return 0;}
static BOOL benchmark43(void){
 operation funcs[9][2]={{udadd,nativeadd},{udadd,helperadd},{udcas,helpercas},{udexchange,nativeexchange},{helperexchange,nativeexchange},{nativeadd,immediateadd},{empty43,immediateadd},{udincwindow,nativeincwindow},{uddecwindow,nativedecwindow}};
 DWORD c,b,v,i,checksum,n=1024,offset;LARGE_INTEGER begin,end,freq;ULONGLONG delta;
 if(!QueryPerformanceFrequency(&freq)||freq.QuadPart<=0)return FALSE;S[8]=freq.LowPart;S[9]=freq.HighPart;
 for(c=0;c<9;c++){S[1]=100+c;
  for(v=0;v<2;v++){word43=0;for(i=0;i<32;i++)funcs[c][v](&word43);}
  for(b=0;b<16;b++){v=(b^(b>>1))&1;word43=0;checksum=0;QueryPerformanceCounter(&begin);for(i=0;i<n;i++)checksum+=funcs[c][v](&word43);QueryPerformanceCounter(&end);delta=(ULONGLONG)(end.QuadPart-begin.QuadPart);
   offset=256+(c*16+b)*8;S[offset]=c;S[offset+1]=v;S[offset+2]=b;S[offset+3]=n;S[offset+4]=(DWORD)delta;S[offset+5]=(DWORD)(delta>>32);S[offset+6]=word43;S[offset+7]=checksum;S[10]++;
   if((c==3||c==4)?(word43!=1||checksum!=n-1):(word43!=(c==8?-(LONG)n:c==6&&v==0?0:(LONG)n)))return FALSE;
   if(c==2&&checksum!=n*(n-1)/2)return FALSE;
  }
 }return TRUE;
}
static BOOL runtime43(const char*name,DWORD slot,DWORD stage){
 typedef WCHAR*(WINAPI* convert)(LONG);typedef void(WINAPI* release)(WCHAR*);typedef UINT(WINAPI* length)(WCHAR*);
 HMODULE h,ole;convert fn;release freefn;length lenfn;DWORD i,n;WCHAR*s;
 S[1]=stage;h=LoadLibraryA(name);S[slot]=(DWORD)h;if(!h){S[slot+1]=GetLastError();return FALSE;}
 fn=(convert)GetProcAddress(h,"__vbaStrI4");ole=LoadLibraryA("OLEAUT32.DLL");if(!fn||!ole)return FALSE;
 freefn=(release)GetProcAddress(ole,"SysFreeString");lenfn=(length)GetProcAddress(ole,"SysStringLen");if(!freefn||!lenfn)return FALSE;
 for(i=0;i<256;i++){s=fn((LONG)i-128);if(!s)return FALSE;n=lenfn(s);if(n==0||n>32){freefn(s);return FALSE;}S[slot+2]++;S[slot+3]+=n;freefn(s);}
 /* Keep loaded mappings for a checkpoint; runtime cleanup belongs to this child. */
 Sleep(3000);return TRUE;
}
static void launch43(const char*tail,DWORD slot,DWORD waitms,BOOL terminate){
 STARTUPINFOA si;PROCESS_INFORMATION pi;char cmd[MAX_PATH];DWORD i,exitcode=0;
 for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;for(i=0;i<sizeof(pi);i++)((BYTE*)&pi)[i]=0;
 si.cb=sizeof(si);si.lpDesktop="winsta0\\default";si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 if(tail[0]=='E'){GetWindowsDirectoryA(cmd,MAX_PATH);lstrcatA(cmd,"\\EXPLORER.EXE");}else{GetSystemDirectoryA(cmd,MAX_PATH);lstrcatA(cmd,"\\NHLOADER.EXE");}
 S[slot]=CreateProcessA(cmd,0,0,0,FALSE,0,0,0,&si,&pi);if(!S[slot]){S[slot+1]=GetLastError();return;}
 S[slot+1]=pi.dwProcessId;S[slot+2]=WaitForSingleObject(pi.hProcess,waitms);GetExitCodeProcess(pi.hProcess,&exitcode);S[slot+3]=exitcode;
 if(terminate&&S[slot+2]==WAIT_TIMEOUT){TerminateProcess(pi.hProcess,0x43a0dead);WaitForSingleObject(pi.hProcess,10000);S[slot+4]=1;}CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
}
void WINAPI entry(void){HANDLE mapping,jobs[4];DWORD i;HMODULE kernel;BOOL ok=FALSE;
 mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x43000001);
 S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x43000002);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);kernel=GetModuleHandleA("KERNEL32.DLL");
 inc43=(unary)GetProcAddress(kernel,"InterlockedIncrement");dec43=(unary)GetProcAddress(kernel,"InterlockedDecrement");add43=(binary)GetProcAddress(kernel,"InterlockedExchangeAdd");exchange43=(binary)GetProcAddress(kernel,"InterlockedExchange");cas43=(ternary)GetProcAddress(kernel,"InterlockedCompareExchange");
 baselinecas43=(ternary)((BYTE*)kernel+K43_CAS_GATEWAY);old_tail43=(DWORD)kernel+K43_EXCHANGE_TAIL;S[25]=(DWORD)kernel;S[26]=(DWORD)baselinecas43;S[27]=old_tail43;
 for(i=0;i<sizeof(k43_cas_bytes);i++)if(((BYTE*)baselinecas43)[i]!=k43_cas_bytes[i]){S[3]=6;goto done;}
 for(i=0;i<sizeof(k43_exchange_bytes);i++)if(((BYTE*)old_tail43)[i]!=k43_exchange_bytes[i]){S[3]=7;goto done;}
 S[20]=(DWORD)inc43;S[21]=(DWORD)dec43;S[22]=(DWORD)add43;S[23]=(DWORD)exchange43;S[24]=(DWORD)cas43;
 if(!inc43||!dec43||!add43||!exchange43||!cas43)goto done;
 S[1]=20;if(!benchmark43()){S[3]=1;goto done;}
 S[1]=30;word43=0;count43=0;for(i=0;i<4;i++){jobs[i]=CreateThread(0,0,concurrent43,(void*)(i+1),0,0);if(!jobs[i]){S[3]=2;goto done;}}
 S[30]=WaitForMultipleObjects(4,jobs,TRUE,120000);for(i=0;i<4;i++)CloseHandle(jobs[i]);S[31]=word43;S[32]=count43;
 if(S[30]>=WAIT_OBJECT_0+4||word43!=8192||count43!=0){S[3]=3;goto done;}
 if(!runtime43("MSVBVM50.DLL",40,50)){S[3]=4;goto done;}if(!runtime43("MSVBVM60.DLL",48,60)){S[3]=5;goto done;}
 S[1]=70;launch43("NHLOADER",56,10000,TRUE);
 S[1]=80;launch43("Explorer",64,2000,FALSE);Sleep(15000);
 ok=TRUE;
 done:S[2]=ok?0x43b0d00d:0x43b0bad0;S[1]=90;UnmapViewOfFile((void*)S);CloseHandle(mapping);ExitProcess(ok?0:0x43000003);
}
