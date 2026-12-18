#include <windows.h>
static DWORD J[2048];static volatile DWORD*S;static CRITICAL_SECTION C;
typedef BOOL (WINAPI *TRYFN)(LPCRITICAL_SECTION);static TRYFN TryFn;static volatile DWORD WorkerResult;
static void begin56(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end56(void){S[22]=0;Sleep(10);}
static BOOL persist56(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V56TRY.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static DWORD WINAPI try_worker56(void*x){WorkerResult=(DWORD)TryFn(&C);return WorkerResult?0x56bad001:0;}
void WINAPI entry(void){
 HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x56af10);
 S=MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x56af11);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x56af5a7a;J[2]=0x56afd001;J[3]=GetCurrentThreadId();J[4]=sizeof(C);J[7]=(DWORD)&C;
 TryFn=(TRYFN)GetProcAddress(GetModuleHandleA("NTDLL.DLL"),"RtlTryEnterCriticalSection");J[12]=(DWORD)TryFn;
 if(sizeof(C)!=24||!TryFn){J[1]++;goto finish;}if(!persist56()){J[1]++;goto finish;}
 begin56(24);J[8]=GetTickCount();
 for(DWORD i=0;i<32;i++){
  DWORD slot=64+i*16;J[slot]=i;InitializeCriticalSection(&C);volatile LONG*p=(volatile LONG*)&C;
  J[slot+1]=(DWORD)TryFn(&C);J[6]++;J[slot+2]=(DWORD)p[1];J[slot+3]=(DWORD)p[2];J[slot+4]=(DWORD)p[3];
  if(!J[slot+1]||p[1]!=0||p[2]!=1||(DWORD)p[3]!=J[3]){J[1]++;end56();goto finish;}
  J[slot+5]=(DWORD)TryFn(&C);J[6]++;J[slot+6]=(DWORD)p[1];J[slot+7]=(DWORD)p[2];J[slot+8]=(DWORD)p[3];
  if(!J[slot+5]||p[1]!=1||p[2]!=2||(DWORD)p[3]!=J[3]){J[1]++;end56();goto finish;}
  LeaveCriticalSection(&C);WorkerResult=0xffffffff;HANDLE t=CreateThread(0,0,try_worker56,0,0,0);
  if(!t){J[1]++;end56();goto finish;}J[slot+9]=WaitForSingleObject(t,5000);DWORD exit=0xffffffff;
  if(!GetExitCodeThread(t,&exit))J[1]++;J[slot+10]=exit;J[slot+11]=WorkerResult;
  J[slot+12]=(DWORD)p[1];J[slot+13]=(DWORD)p[2];J[slot+14]=(DWORD)p[3];
  if(J[slot+9]!=WAIT_OBJECT_0||exit||WorkerResult||p[1]!=0||p[2]!=1||(DWORD)p[3]!=J[3]){J[1]++;CloseHandle(t);end56();goto finish;}
  J[6]++;CloseHandle(t);LeaveCriticalSection(&C);
  J[slot+15]=(p[1]==-1&&p[2]==0&&p[3]==0)?0x56af0001:0x56afbad0;
  if(J[slot+15]!=0x56af0001){J[1]++;end56();goto finish;}DeleteCriticalSection(&C);J[5]++;
 }
 J[9]=GetTickCount();end56();
 finish:J[2]=0x56afd00d;if(!persist56())J[1]++;begin56(99);end56();S[10]=1;S[11]=J[1];S[2]=J[1]?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(J[1]);
}
