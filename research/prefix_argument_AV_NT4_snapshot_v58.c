#include <windows.h>
#include <stddef.h>
#include "prefix_argument_AV_payload_v58.h"
typedef struct {DWORD ContextFlags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;BYTE Float[112];DWORD SegGs,SegFs,SegEs,SegDs,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,SegCs,EFlags,Esp,SegSs;} NT4_CONTEXT58;
typedef struct {DWORD Code,Flags,Next,Address,Count,Information[15];} NT4_EXCEPTION58;
static DWORD J[16384],Errors58,Active58,Mode58,Faults58;
static volatile DWORD*S;
static volatile DWORD SavedSp58,NewSp58,Fn58,DonePc58,OldSEH58,OldBase58,OldLimit58,NewSEH58,NewBase58,NewLimit58;
static volatile DWORD Region58,Source58,Seed58,ActualFlags58,FaultPage58;
static volatile DWORD Out58[9],Context58[32],SourceOut58[9];
static BOOL persist58(void){DWORD n=0;HANDLE h=CreateFileA("C:\\V58EAV.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,J,sizeof(J),&n,0)&&n==sizeof(J);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static void begin58(DWORD phase){S[20]=0x49aab001;S[21]=phase;S[23]=GetCurrentThreadId();S[22]=1;S[1]=5550+phase;}
static void end58(void){S[22]=0;Sleep(20);}
static LONG __cdecl seh58(NT4_EXCEPTION58*e,void*frame,NT4_CONTEXT58*c,void*dispatcher){
 (void)dispatcher;DWORD h=64+Active58*256;Faults58++;J[4]++;J[h+6]=Faults58;
 J[h+168]=e->Code;J[h+169]=e->Flags;J[h+170]=e->Next;J[h+171]=e->Address;J[h+172]=e->Count;
 for(DWORD k=0;k<4;k++)J[h+173+k]=e->Information[k];J[h+177]=(DWORD)frame;
 for(DWORD k=0;k<51;k++)J[h+64+k]=((DWORD*)c)[k];
 if(Mode58!=1||Faults58!=1||e->Code!=0xc0000005||e->Count<2||e->Information[0]!=0||
    e->Information[1]<FaultPage58||e->Information[1]>=FaultPage58+4096||(DWORD)frame!=NewSEH58){
  Errors58|=0x100;J[h+61]|=1;J[1]=Errors58;persist58();Mode58=0;return 1;
 }
 for(DWORD k=0;k<32;k++)J[h+192+k]=((DWORD*)(Source58-168))[k];
 DWORD old=0;if(!VirtualProtect((void*)FaultPage58,4096,PAGE_READWRITE,&old)){Errors58|=0x200;J[h+61]|=2;J[1]=Errors58;persist58();Mode58=0;return 1;}
 J[h+62]=old;for(DWORD k=0;k<51;k++)J[h+116+k]=((DWORD*)c)[k];J[9]++;return 0;
}
static __attribute__((noinline)) void invoke58(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp58;"
 "movl $2f,_DonePc58;movl _NewSp58,%%eax;movl _DonePc58,%%edx;movl %%edx,(%%eax);"
 "movl %%fs:0,%%eax;movl %%eax,_OldSEH58;movl %%fs:4,%%eax;movl %%eax,_OldBase58;movl %%fs:8,%%eax;movl %%eax,_OldLimit58;"
 "movl _NewSEH58,%%eax;movl %%eax,%%fs:0;movl _NewBase58,%%eax;movl %%eax,%%fs:4;movl _NewLimit58,%%eax;movl %%eax,%%fs:8;"
 "pushl $0x202;popfl;pushfl;popl _ActualFlags58;"
 "movl _Seed58,%%eax;movl $0x22334455,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "movl _NewSp58,%%esp;jmp *_Fn58;2:pushfl;pushal;movl %%esp,%%esi;movl $_Out58,%%edi;movl $9,%%ecx;cld;rep movsl;addl $36,%%esp;"
 "movl _Source58,%%esi;subl $168,%%esi;movl $_Context58,%%edi;movl $32,%%ecx;rep movsl;"
 "movl _Source58,%%esi;movl $_SourceOut58,%%edi;movl $9,%%ecx;rep movsl;"
 "movl _SavedSp58,%%esp;movl _OldSEH58,%%eax;movl %%eax,%%fs:0;movl _OldBase58,%%eax;movl %%eax,%%fs:4;movl _OldLimit58,%%eax;movl %%eax,%%fs:8;"
 "popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;":::"eax","ecx","edx","memory","cc");}
void WINAPI entry(void){
 HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x58e60010);
 S=MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x58e60011);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x58e65a7a;J[2]=0x58e6d001;J[7]=sizeof(NT4_CONTEXT58);J[8]=GetCurrentThreadId();
 if(sizeof(NT4_CONTEXT58)!=204||offsetof(NT4_CONTEXT58,Eip)!=0xb8||offsetof(NT4_CONTEXT58,EFlags)!=0xc0||offsetof(NT4_CONTEXT58,Esp)!=0xc4){Errors58|=1;goto finish;}
 if(!persist58()){Errors58|=2;goto finish;}
 BYTE*code=VirtualAlloc((void*)0x62000000,4096,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
 BYTE*region=VirtualAlloc(0,32768,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
 J[5]=(DWORD)code;J[6]=(DWORD)region;if(!code||!region||(DWORD)code!=0x62000000){Errors58|=4;goto finish;}
 Fn58=(DWORD)code;Region58=(DWORD)region;NewBase58=Region58+32768;NewLimit58=Region58;NewSEH58=Region58+0x7f00;NewSp58=Region58+0x5ff8;Source58=NewSp58+20;FaultPage58=Region58+0x6000;
 static const DWORD seeds[2]={0,0xffffffff};
 for(DWORD family=0;family<2;family++)for(DWORD n=0;n<2;n++)for(DWORD version=0;version<3;version++){
  Active58=family*6+n*3+version;DWORD h=64+Active58*256,old=0,ignored=0;Faults58=0;Seed58=seeds[n];
  if(!VirtualProtect(region,32768,PAGE_READWRITE,&old)){Errors58|=8;break;}
  for(DWORD k=0;k<8192;k++)((DWORD*)region)[k]=0xa5a5a5a5;
  DWORD*args=(DWORD*)NewSp58;args[0]=0;args[1]=0x400000;args[2]=Source58;args[3]=0x12345678;args[4]=4;
  for(DWORD k=0;k<8;k++)((DWORD*)Source58)[k]=Seed58;((DWORD*)Source58)[8]=0x202;
  ((DWORD*)NewSEH58)[0]=0xffffffff;((DWORD*)NewSEH58)[1]=(DWORD)seh58;
  if(!VirtualProtect(code,4096,PAGE_READWRITE,&old)){Errors58|=8;break;}for(DWORD k=0;k<134;k++)code[k]=ArgumentPayload58[version][k];
  if(!VirtualProtect(code,4096,PAGE_EXECUTE_READ,&ignored)||!FlushInstructionCache(GetCurrentProcess(),code,134)){Errors58|=8;break;}
  J[h]=Active58;J[h+1]=family;J[h+2]=version;J[h+3]=Seed58;J[h+4]=NewSp58;J[h+5]=0x202;J[h+7]=1;
  if(family&&!VirtualProtect((void*)FaultPage58,4096,PAGE_NOACCESS,&old)){Errors58|=8;break;}
  Mode58=1;begin58(60+Active58);invoke58();Mode58=0;end58();J[h+7]=2;
  J[h+17]=OldSEH58;J[h+18]=OldBase58;J[h+19]=OldLimit58;J[h+63]=ActualFlags58;
  for(DWORD k=0;k<9;k++){J[h+8+k]=Out58[k];J[h+52+k]=SourceOut58[k];}
  for(DWORD k=0;k<32;k++)J[h+20+k]=Context58[k];
  DWORD now0,now4,now8;__asm__ __volatile__("movl %%fs:0,%0;movl %%fs:4,%1;movl %%fs:8,%2":"=r"(now0),"=r"(now4),"=r"(now8));
  if(now0!=OldSEH58||now4!=OldBase58||now8!=OldLimit58){Errors58|=0x10;J[h+61]|=4;}else J[10]++;
  if(ActualFlags58!=0x202){Errors58|=0x20;J[h+61]|=8;}
  if(Faults58!=family){Errors58|=0x40;J[h+61]|=16;}
  J[3]++;J[1]=Errors58;if(!persist58())Errors58|=2;
 }
 if(!VirtualFree(code,0,MEM_RELEASE)||!VirtualFree(region,0,MEM_RELEASE))Errors58|=0x80;
 finish:J[1]=Errors58;J[2]=0x58e6d00d;if(!persist58())Errors58|=2;begin58(99);end58();S[10]=J[3];S[11]=Errors58;S[2]=Errors58?0x43b0bad0:0x43b0d00d;S[1]=5585;Sleep(5000);ExitProcess(Errors58);
}
