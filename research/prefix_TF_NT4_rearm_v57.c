#include <windows.h>
#include <stddef.h>
#include "prefix_TF_payload_v57.h"
/* NT4-only consumed prefix, bound to original NTDLL stores. No later extension. */
typedef struct {DWORD ContextFlags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;BYTE OpaqueFloat[112];DWORD SegGs,SegFs,SegEs,SegDs,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,SegCs,EFlags,Esp,SegSs;} NT4_CONTEXT57;
typedef struct {DWORD Code,Flags,Next,Address,Count,Information[15];} NT4_EXCEPTION57;
typedef struct {NT4_EXCEPTION57*ExceptionRecord;NT4_CONTEXT57*ContextRecord;} NT4_POINTERS57;
static DWORD J[16384],Records57,Errors57,Active57,Variant57,Base57,Steps57,Ready57,Rearms57,ArrivedTF57,ReadyResumeFlags57;
static volatile DWORD*S;static volatile DWORD Fn57,SavedSp57,DonePc57,CallPc57,Source57,Seed57,SourceFlags57,Debug57,Mode57;
static volatile DWORD Out57[9],SourceOut57[9],NormalSnapshot57[32];
static DWORD ReadySnapshot57[32];
static void begin57(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end57(void){S[22]=0;Sleep(20);}
static BOOL persist57(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V57TF3.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static LONG WINAPI filter57(NT4_POINTERS57*ep){
 NT4_CONTEXT57*c=ep->ContextRecord;NT4_EXCEPTION57*r=ep->ExceptionRecord;
 if(Mode57!=1||r->Code!=EXCEPTION_SINGLE_STEP){Errors57|=0x40;J[1]=Errors57;persist57();return EXCEPTION_CONTINUE_SEARCH;}
 if(Records57>=900){Errors57|=0x80;c->EFlags&=~0x100;Mode57=0;return EXCEPTION_CONTINUE_EXECUTION;}
 DWORD off=c->Eip-Base57,kind=0;if(c->EFlags&0x100)ArrivedTF57++;
 if(c->Eip==DonePc57){off=0xffffffff;kind=2;Mode57=2;c->EFlags&=~0x100;}
 else if(c->Eip==CallPc57){off=0xfffffffe;kind=1;}
 else {BOOL legal=FALSE;for(DWORD k=0;k<LegalCount57[Variant57];k++)if(off==LegalPC57[Variant57][k])legal=TRUE;
  if(!legal){Errors57|=0x100;c->EFlags&=~0x100;Mode57=0;}
  else if(off==125){volatile DWORD*p=(volatile DWORD*)(Source57-168);for(DWORD k=0;k<32;k++)ReadySnapshot57[k]=p[k];Ready57++;}
 }
 DWORD a=1280+Records57*16;J[a]=Active57;J[a+1]=Variant57;J[a+2]=r->Code;J[a+3]=off;J[a+4]=c->EFlags;J[a+5]=c->Eax;J[a+6]=c->Ecx;J[a+7]=c->Edx;J[a+8]=c->Ebx;J[a+9]=c->Esp;J[a+10]=c->Ebp;J[a+11]=c->Esi;J[a+12]=c->Edi;J[a+13]=c->SegCs;J[a+14]=c->SegSs;J[a+15]=kind;
 Records57++;Steps57++;S[10]=Records57;if(Mode57==1){c->EFlags|=0x100;Rearms57++;if(off==125)ReadyResumeFlags57=c->EFlags;}return EXCEPTION_CONTINUE_EXECUTION;
}
static __attribute__((noinline)) void invoke57(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp57;"
 "subl $36,%%esp;cld;movl %%esp,_Source57;pushfl;popl _SourceFlags57;movl %%esp,%%edi;movl _Seed57,%%eax;movl $8,%%ecx;rep stosl;"
 "movl _Source57,%%edx;movl _SourceFlags57,%%eax;movl %%eax,32(%%edx);"
 "pushl $4;pushl $0x12345678;pushl _Source57;pushl $0x00400000;movl $2f,_DonePc57;movl $1f,_CallPc57;"
 "movl _Seed57,%%eax;movl $0x22334455,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl _SourceFlags57;cmpl $0,_Debug57;je 3f;orl $0x100,(%%esp);3:popfl;1:call *_Fn57;2:pushfl;pushal;"
 "movl %%esp,%%esi;movl $_Out57,%%edi;movl $9,%%ecx;cld;rep movsl;addl $36,%%esp;"
 "cmpl $0,_Debug57;jne 4f;movl _Source57,%%esi;subl $168,%%esi;movl $_NormalSnapshot57,%%edi;movl $32,%%ecx;rep movsl;"
 "4:movl _Source57,%%esi;movl $_SourceOut57,%%edi;movl $9,%%ecx;rep movsl;movl _SavedSp57,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;"
 :::"eax","ecx","edx","memory","cc");}
void WINAPI entry(void){
 HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x57d50010);
 S=MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x57d50011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x57d55a7a;J[2]=0x57d5d001;J[6]=sizeof(NT4_CONTEXT57);J[7]=GetCurrentThreadId();
 J[16]=offsetof(NT4_CONTEXT57,Eip);J[17]=offsetof(NT4_CONTEXT57,EFlags);J[18]=offsetof(NT4_CONTEXT57,Esp);J[19]=offsetof(NT4_CONTEXT57,Eax);J[20]=offsetof(NT4_CONTEXT57,SegSs);
 if(J[6]!=204||J[16]!=0xb8||J[17]!=0xc0||J[18]!=0xc4||J[19]!=0xb0||J[20]!=0xc8){Errors57|=1;goto finish;}
 if(!persist57()){Errors57|=2;goto finish;}
 BYTE*code=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!code){Errors57|=4;goto finish;}Base57=Fn57=(DWORD)code;J[5]=Base57;
 LPTOP_LEVEL_EXCEPTION_FILTER previous=SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)filter57);
 static const DWORD seeds[4]={0,1,0x7fffffff,0xffffffff};
 for(DWORD debug=1;debug<2;debug++)for(DWORD n=0;n<4;n++)for(DWORD version=0;version<2;version++){
  Active57=debug*8+n*2+version;Variant57=version;Seed57=seeds[n];Debug57=debug;Ready57=Steps57=Rearms57=ArrivedTF57=ReadyResumeFlags57=0;DWORD h=64+Active57*64,old=0,ignored=0;
  J[h]=Active57;J[h+1]=version;J[h+2]=Seed57;J[h+3]=debug;J[h+7]=Records57;
  if(!VirtualProtect(code,4096,PAGE_READWRITE,&old)){Errors57|=8;break;}for(DWORD k=0;k<134;k++)code[k]=Payload57[version][k];
  if(!VirtualProtect(code,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,134)){Errors57|=8;break;}
  Mode57=debug?1:0;begin57(debug?43+version:45);invoke57();end57();
  J[h+4]=Source57;J[h+5]=SourceFlags57;J[h+6]=Steps57;J[h+17]=Mode57;J[h+18]=Ready57;J[h+19]=Records57;J[h+61]=Rearms57;J[h+62]=ArrivedTF57;J[h+63]=ReadyResumeFlags57;
  for(DWORD k=0;k<9;k++){J[h+8+k]=Out57[k];J[h+52+k]=SourceOut57[k];}
  for(DWORD k=0;k<32;k++)J[h+20+k]=debug?ReadySnapshot57[k]:NormalSnapshot57[k];
  if(debug&&(Mode57!=2||Ready57!=1||!Steps57))Errors57|=16;
  if(!debug&&Steps57)Errors57|=16;J[4]++;J[1]=Errors57;J[3]=Records57;if(!persist57())Errors57|=2;
 }
 SetUnhandledExceptionFilter(previous);if(!VirtualFree(code,0,MEM_RELEASE))Errors57|=32;
 finish:J[1]=Errors57;J[3]=Records57;J[2]=0x57d5d00d;if(!persist57())Errors57|=2;begin57(99);end57();S[10]=Records57;S[11]=Errors57;S[2]=Errors57?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(Errors57);
}
