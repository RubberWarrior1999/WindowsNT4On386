#include <windows.h>
typedef LONG(WINAPI*CAS55)(volatile LONG*,LONG,LONG);
static DWORD J[512];static volatile DWORD*S;
static void begin55(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end55(void){S[22]=0;Sleep(10);}
static BOOL persist55(void){DWORD bytes=0;HANDLE h=CreateFileA("C:\\V55B2.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&bytes,0)&&bytes==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x55ca0010);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x55ca0011);
 S[1]=5550;S[2]=0;SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x55caba7a;J[11]=GetCurrentThreadId();
 CAS55 cas=(CAS55)GetProcAddress(GetModuleHandleA("KERNEL32.DLL"),"InterlockedCompareExchange");J[3]=(DWORD)cas;
 volatile LONG*p=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);J[4]=(DWORD)p;
 if(!cas||!p){J[1]++;goto finish;}J[2]=0x55cad001;if(!persist55()){J[1]++;goto finish;}
 begin55(12);J[12]=GetTickCount();Sleep(15000);J[13]=GetTickCount();end55();J[14]=120000;
 begin55(9);J[5]=GetTickCount();S[32]=J[5];S[33]=120000;Sleep(120000);J[6]=GetTickCount();S[34]=J[6];end55();
 begin55(10);J[7]=GetTickCount();for(DWORD i=0;i<100;i++){LONG old=cas(p,(LONG)(i+1),(LONG)i);J[9]+=(DWORD)old;if(old!=(LONG)i)J[1]++;}
 J[10]=(DWORD)*p;Sleep(3000);J[8]=GetTickCount();end55();if(J[9]!=4950||J[10]!=100)J[1]++;
 if(!VirtualFree((void*)p,0,MEM_RELEASE))J[1]++;
 finish:J[2]=0x55cad00d;if(!persist55())J[1]++;
 begin55(99);end55();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
