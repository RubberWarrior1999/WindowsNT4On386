#include <windows.h>
#include <stddef.h>
#include "ENTER_TF_payload_v58.h"
/* NT4-only consumed prefix, bound to original NTDLL stores. No later extension. */
typedef struct {DWORD ContextFlags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;BYTE OpaqueFloat[112];DWORD SegGs,SegFs,SegEs,SegDs,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,SegCs,EFlags,Esp,SegSs;} NT4_CONTEXT58;
typedef struct {DWORD Code,Flags,Next,Address,Count,Information[15];} NT4_EXCEPTION58;
typedef struct {NT4_EXCEPTION58*ExceptionRecord;NT4_CONTEXT58*ContextRecord;} NT4_POINTERS58;
static DWORD J[16384],Records58,Errors58,Active58,Variant58,Base58,Steps58,Ready58,Rearms58,ArrivedTF58,ReadyResumeFlags58;
static volatile DWORD*S;static volatile DWORD Fn58,SavedSp58,DonePc58,CallPc58,Source58,Seed58,SourceFlags58,Debug58,Mode58;
static volatile DWORD Out58[9],SourceOut58[9],NormalSnapshot58[32];
static DWORD ReadySnapshot58[32];
static void begin58(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end58(void){S[22]=0;Sleep(20);}
static BOOL persist58(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V58ENT.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static LONG WINAPI filter58(NT4_POINTERS58*ep){
 NT4_CONTEXT58*c=ep->ContextRecord;NT4_EXCEPTION58*r=ep->ExceptionRecord;
 if(Mode58!=1||r->Code!=EXCEPTION_SINGLE_STEP){Errors58|=0x40;J[1]=Errors58;persist58();return EXCEPTION_CONTINUE_SEARCH;}
 if(Records58>=900){Errors58|=0x80;c->EFlags&=~0x100;Mode58=0;return EXCEPTION_CONTINUE_EXECUTION;}
 DWORD off=c->Eip-Base58,kind=0;if(c->EFlags&0x100)ArrivedTF58++;
 if(c->Eip==DonePc58){off=0xffffffff;kind=2;Mode58=2;c->EFlags&=~0x100;}
 else if(c->Eip==CallPc58){off=0xfffffffe;kind=1;}
 else {BOOL legal=FALSE;for(DWORD k=0;k<LegalCount58[Variant58];k++)if(off==LegalPC58[Variant58][k])legal=TRUE;
  if(!legal){Errors58|=0x100;c->EFlags&=~0x100;Mode58=0;}
  else if(off==125){volatile DWORD*p=(volatile DWORD*)(Source58-168);for(DWORD k=0;k<32;k++)ReadySnapshot58[k]=p[k];Ready58++;}
 }
 DWORD a=1280+Records58*16;J[a]=Active58;J[a+1]=Variant58;J[a+2]=r->Code;J[a+3]=off;J[a+4]=c->EFlags;J[a+5]=c->Eax;J[a+6]=c->Ecx;J[a+7]=c->Edx;J[a+8]=c->Ebx;J[a+9]=c->Esp;J[a+10]=c->Ebp;J[a+11]=c->Esi;J[a+12]=c->Edi;J[a+13]=c->SegCs;J[a+14]=c->SegSs;J[a+15]=kind;
 Records58++;Steps58++;S[10]=Records58;if(Mode58==1){c->EFlags|=0x100;Rearms58++;if(off==125)ReadyResumeFlags58=c->EFlags;}return EXCEPTION_CONTINUE_EXECUTION;
}
static __attribute__((noinline)) void invoke58(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp58;"
 "subl $36,%%esp;cld;movl %%esp,_Source58;pushfl;popl _SourceFlags58;movl %%esp,%%edi;movl _Seed58,%%eax;movl $8,%%ecx;rep stosl;"
 "movl _Source58,%%edx;movl _SourceFlags58,%%eax;movl %%eax,32(%%edx);"
 "pushl $4;pushl $0x12345678;pushl _Source58;pushl $0x00400000;movl $2f,_DonePc58;movl $1f,_CallPc58;"
 "movl _Seed58,%%eax;movl $0x22334455,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl _SourceFlags58;cmpl $0,_Debug58;je 3f;orl $0x100,(%%esp);3:popfl;1:call *_Fn58;2:pushfl;pushal;"
 "movl %%esp,%%esi;movl $_Out58,%%edi;movl $9,%%ecx;cld;rep movsl;addl $36,%%esp;"
 "cmpl $0,_Debug58;jne 4f;movl _Source58,%%esi;subl $168,%%esi;movl $_NormalSnapshot58,%%edi;movl $32,%%ecx;rep movsl;"
 "4:movl _Source58,%%esi;movl $_SourceOut58,%%edi;movl $9,%%ecx;rep movsl;movl _SavedSp58,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;"
 :::"eax","ecx","edx","memory","cc");}
void WINAPI entry(void){
 HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x58d50010);
 S=MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x58d50011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x58d55a7a;J[2]=0x58d5d001;J[6]=sizeof(NT4_CONTEXT58);J[7]=GetCurrentThreadId();
 J[16]=offsetof(NT4_CONTEXT58,Eip);J[17]=offsetof(NT4_CONTEXT58,EFlags);J[18]=offsetof(NT4_CONTEXT58,Esp);J[19]=offsetof(NT4_CONTEXT58,Eax);J[20]=offsetof(NT4_CONTEXT58,SegSs);
 if(J[6]!=204||J[16]!=0xb8||J[17]!=0xc0||J[18]!=0xc4||J[19]!=0xb0||J[20]!=0xc8){Errors58|=1;goto finish;}
 if(!persist58()){Errors58|=2;goto finish;}
 BYTE*code=VirtualAlloc(0,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!code){Errors58|=4;goto finish;}Base58=Fn58=(DWORD)code;J[5]=Base58;
 LPTOP_LEVEL_EXCEPTION_FILTER previous=SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)filter58);
 static const DWORD seeds[4]={0,1,0x7fffffff,0xffffffff};
 for(DWORD debug=0;debug<2;debug++)for(DWORD n=0;n<4;n++)for(DWORD version=1;version<2;version++){
  Active58=debug*8+n*2+version;Variant58=version;Seed58=seeds[n];Debug58=debug;Ready58=Steps58=Rearms58=ArrivedTF58=ReadyResumeFlags58=0;DWORD h=64+Active58*64,old=0,ignored=0;
  J[h]=Active58;J[h+1]=version;J[h+2]=Seed58;J[h+3]=debug;J[h+7]=Records58;
  if(!VirtualProtect(code,4096,PAGE_READWRITE,&old)){Errors58|=8;break;}for(DWORD k=0;k<134;k++)code[k]=Payload58[version][k];
  if(!VirtualProtect(code,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,134)){Errors58|=8;break;}
  Mode58=debug?1:0;begin58(debug?51+version:53);invoke58();end58();
  J[h+4]=Source58;J[h+5]=SourceFlags58;J[h+6]=Steps58;J[h+17]=Mode58;J[h+18]=Ready58;J[h+19]=Records58;J[h+61]=Rearms58;J[h+62]=ArrivedTF58;J[h+63]=ReadyResumeFlags58;
  for(DWORD k=0;k<9;k++){J[h+8+k]=Out58[k];J[h+52+k]=SourceOut58[k];}
  for(DWORD k=0;k<32;k++)J[h+20+k]=debug?ReadySnapshot58[k]:NormalSnapshot58[k];
  if(debug&&(Mode58!=2||Ready58!=1||!Steps58))Errors58|=16;
  if(!debug&&Steps58)Errors58|=16;J[4]++;J[1]=Errors58;J[3]=Records58;if(!persist58())Errors58|=2;
 }
 SetUnhandledExceptionFilter(previous);if(!VirtualFree(code,0,MEM_RELEASE))Errors58|=32;
 finish:J[1]=Errors58;J[3]=Records58;J[2]=0x58d5d00d;if(!persist58())Errors58|=2;begin58(99);end58();S[10]=Records58;S[11]=Errors58;S[2]=Errors58?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(Errors58);
}
