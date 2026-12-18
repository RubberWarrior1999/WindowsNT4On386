#include <windows.h>
static DWORD J[1024];static volatile DWORD*S;static volatile LONG Counter;
typedef LONG(WINAPI*CASFN)(volatile LONG*,LONG,LONG);static CASFN Fn;
static void begin56(DWORD p){S[20]=0x49aab001;S[21]=p;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+p;}
static void end56(void){S[22]=0;Sleep(10);}
static BOOL persist56(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V56CAS.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x56c510);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x56c511);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x56c55a7a;J[2]=0x56c5d001;J[3]=GetCurrentThreadId();J[4]=(DWORD)&Counter;
 Fn=(CASFN)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedCompareExchange");J[7]=(DWORD)Fn;if(!Fn){J[1]++;goto finish;}
 Counter=0;J[14]=(DWORD)Fn(&Counter,1,0);J[15]=(DWORD)Counter;if(J[14]||J[15]!=1){J[1]++;goto finish;}if(!persist56()){J[1]++;goto finish;}
 begin56(27);J[10]=GetTickCount();
 for(DWORD n=0;n<512;n++){DWORD old=0x13570000+n,desired=0x24680000+n;Counter=(LONG)old;DWORD ret=(DWORD)Fn(&Counter,(LONG)desired,(LONG)old);
  if(ret!=old||(DWORD)Counter!=desired)J[1]++;J[5]++;if(n<16){DWORD at=32+n*4;J[at]=old;J[at+1]=desired;J[at+2]=ret;J[at+3]=(DWORD)Counter;}}
 J[11]=GetTickCount();end56();begin56(28);J[12]=GetTickCount();
 for(DWORD n=0;n<512;n++){DWORD old=0xabc00000+n,desired=0xdef00000+n;Counter=(LONG)old;DWORD ret=(DWORD)Fn(&Counter,(LONG)desired,(LONG)(old^1));
  if(ret!=old||(DWORD)Counter!=old)J[1]++;J[6]++;if(n<16){DWORD at=128+n*4;J[at]=old;J[at+1]=desired;J[at+2]=ret;J[at+3]=(DWORD)Counter;}}
 J[13]=GetTickCount();end56();
 finish:J[2]=0x56c5d00d;if(!persist56())J[1]++;begin56(99);end56();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
