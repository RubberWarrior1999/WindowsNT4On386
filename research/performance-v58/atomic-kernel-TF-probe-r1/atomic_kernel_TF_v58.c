/* Complete private PrepareWrite copies; existing NT4 MM/raise implementations. */
typedef unsigned long DWORD; typedef unsigned short WORD; typedef unsigned char BYTE; typedef long NTSTATUS;
typedef struct {WORD Length,MaximumLength;WORD*Buffer;} USTRING58;
typedef struct {DWORD Length;void*Root;USTRING58*Name;DWORD Attributes;void*Security;void*QoS;} OBJECT58;
typedef struct {NTSTATUS Status;DWORD Information;} IOSB58;
typedef struct {DWORD Flags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;BYTE Float[112];DWORD Gs,Fs,Es,Ds,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,Cs,EFlags,Esp,Ss;} CONTEXT58;
typedef struct {DWORD Code,Flags,Next,Address,Count,Information[15];} EXCEPTION58;
typedef struct {void*Previous;void*Handler;} SEH58;
#define IMP __declspec(dllimport)
IMP NTSTATUS __stdcall ZwCreateFile(void**,DWORD,OBJECT58*,IOSB58*,void*,DWORD,DWORD,DWORD,DWORD,void*,DWORD);
IMP NTSTATUS __stdcall ZwWriteFile(void*,void*,void*,void*,IOSB58*,void*,DWORD,void*,void*);
IMP NTSTATUS __stdcall ZwClose(void*);
IMP NTSTATUS __stdcall ZwAllocateVirtualMemory(void*,void**,DWORD,DWORD*,DWORD,DWORD);
IMP NTSTATUS __stdcall ZwFreeVirtualMemory(void*,void**,DWORD*,DWORD);
IMP void* __stdcall ExAllocatePool(DWORD,DWORD);
IMP void __stdcall ExFreePool(void*);
IMP void __stdcall RtlUnwind(void*,void*,EXCEPTION58*,void*);
IMP void __stdcall I386StaticPrepareWrite(void*,void*,void*,DWORD);
#include "atomic_kernel_units_v58.h"
static volatile DWORD J58[16384],Errors58,Version58,Kind58,Active58,Source58,SourceFlags58,EntryFlags58;
static volatile DWORD Fn58,SavedSp58,RecoverPc58,FaultPc58,Target58,Length58,Seed58,Thrown58,OwnFrame58;
static volatile DWORD HelperOut58[9],FinalOut58[9],SourceOut58[9],Snapshot58[32];
static volatile DWORD TraceCount58,Ready58,Stopped58,CallPc58;
static DWORD KernelTarget58[4];
static volatile DWORD Value58;
static const DWORD Values58[4]={0,1,0x7fffffff,0xffffffff},Operands58[4]={1,0xffffffff,1,1},InputFlags58[4]={0,0x8d5,0x45,0x890};
NTSTATUS __stdcall DriverEntry(void*,void*);

static NTSTATUS persist58(void){
 static WORD path[]={'\\','D','o','s','D','e','v','i','c','e','s','\\','C',':','\\','V','5','8','X','T','K','.','B','I','N',0};
 USTRING58 u={sizeof(path)-2,sizeof(path),path};OBJECT58 a={sizeof(OBJECT58),0,&u,0x40,0,0};IOSB58 io;void*h=0;
 NTSTATUS s=ZwCreateFile(&h,0x100002,&a,&io,0,0x80,1,5,0x62,0,0);J58[22]=(DWORD)s;if(s<0)return s;
 s=ZwWriteFile(h,0,0,0,&io,(void*)J58,sizeof(J58),0,0);if(s>=0&&io.Information!=sizeof(J58))s=(NTSTATUS)0xc0000001;ZwClose(h);return s;
}
static DWORD __cdecl handler58(EXCEPTION58*r,SEH58*est,CONTEXT58*c,void*dispatcher){
 (void)dispatcher;
 if(Active58&&r->Code==0x80000004){
  DWORD pc=c->Eip,legal=pc==RecoverPc58||pc==CallPc58||pc==Fn58+128;
  for(DWORD k=0;k<UnitLegalCount58[Version58];k++)if(pc==Fn58+UnitLegal58[Version58][k])legal=1;
  for(DWORD k=0;k<HelperLegalCount58;k++)if(pc==0x801f2c40+HelperLegal58[k])legal=1;
  if(!legal||c->Cs!=8||c->Ss!=0x10||TraceCount58>=1260){Errors58|=0x200;c->EFlags&=~0x100;Active58=0;return 0;}
  if(pc==0x801f2cbd){volatile DWORD*p=(volatile DWORD*)(Source58-168);for(DWORD k=0;k<32;k++)Snapshot58[k]=p[k];Ready58++;}
  if(pc==RecoverPc58){c->EFlags&=~0x100;Active58=0;Stopped58++;}else c->EFlags|=0x100;
  DWORD at=1024+TraceCount58*12;J58[at]=(J58[25]-64)/128;J58[at+1]=pc;J58[at+2]=c->EFlags;J58[at+3]=c->Eax;J58[at+4]=c->Ecx;J58[at+5]=c->Edx;J58[at+6]=c->Ebx;J58[at+7]=c->Esp;J58[at+8]=c->Ebp;J58[at+9]=c->Esi;J58[at+10]=c->Edi;J58[at+11]=c->Cs;
  TraceCount58++;J58[3]=TraceCount58;return 0;
 }
 if(r->Flags&6)return 1;
 if(!Active58||Kind58<3||r->Code!=0xc0000005||(DWORD)est!=OwnFrame58)return 1;
 if(Thrown58){Errors58|=0x100;return 1;}
 DWORD a=J58[25];J58[a+91]=r->Code;J58[a+92]=r->Address;J58[a+93]=c->Eip;J58[a+94]=c->Esp;
 J58[a+95]=r->Count;J58[a+96]=r->Information[0];J58[a+97]=r->Information[1];
 J58[a+102]=r->Flags;Thrown58=1;
 /* ExRaiseStatus is noncontinuable. Catch through ordinary native unwind;
    never clear its flags or return ExceptionContinueExecution. NT4 x86
    RtlUnwind resumes at its caller; TargetIp is unused in this version. */
 RtlUnwind(est,0,r,0);J58[a+103]=r->Flags;J58[a+104]=1;
 __asm__ __volatile__("cli;movl _Source58,%%esp;popal;popfl;leal 4(%%esp),%%esp;jmp *_RecoverPc58":::"memory");
 __builtin_unreachable();
}
static __attribute__((noinline)) void invoke58(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp58;"
 "leal -40(%%esp),%%eax;movl %%eax,_Source58;movl $2f,_RecoverPc58;movl $1f,_CallPc58;"
 "movl _Seed58,%%eax;movl _Target58,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl _SourceFlags58;popfl;1:call *_Fn58;"
 "2:pushfl;pushal;movl %%esp,%%esi;movl $_FinalOut58,%%edi;movl $9,%%ecx;cld;rep movsl;"
 "pushl _EntryFlags58;popfl;movl _SavedSp58,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;"
 :::"eax","ecx","edx","memory","cc");}

NTSTATUS __stdcall DriverEntry(void*object,void*registry){
 (void)object;(void)registry;volatile SEH58 frame;DWORD previous=0,now=0,irql=0;BYTE*pool=0;
 J58[0]=0x58c05a7a;J58[2]=0x58c00001;J58[5]=(DWORD)DriverEntry;J58[6]=sizeof(CONTEXT58);J58[7]=0;
 __asm__ __volatile__("pushfl;popl %0;movzbl %%fs:0x24,%1;movl %%fs:0,%2":"=r"(now),"=r"(irql),"=r"(previous));EntryFlags58=now;
 J58[20]=previous;J58[24]=irql;J58[26]=EntryFlags58;
 if(irql||!(EntryFlags58&0x200)||sizeof(CONTEXT58)!=204){Errors58|=1;goto finish;}
 pool=(BYTE*)ExAllocatePool(0,3*160);if(!pool){Errors58|=2;goto finish;}
 DWORD base=(DWORD)I386StaticPrepareWrite-0xf2c40;J58[27]=base;J58[28]=(DWORD)pool;
 for(DWORD v=0;v<3;v++){
  BYTE*p=pool+v*160;for(DWORD k=0;k<160;k++)p[k]=0xcc;
  for(DWORD k=0;k<UnitBytes58[v];k++)p[k]=AtomicPayload58[v][k];p[128]=0xc3;
  *(DWORD*)(p+13)=(DWORD)(p+10)-base;
  *(DWORD*)(p+39)=base+0xf2c40-(DWORD)(p+43);
  *(DWORD*)(p+UnitBytes58[v]-4)=128-UnitBytes58[v];
 }
 J58[29]=480;J58[30]=(DWORD)I386StaticPrepareWrite;
 for(DWORD k=0;k<480;k++)((volatile BYTE*)(J58+900))[k]=pool[k];
 frame.Previous=(void*)previous;frame.Handler=(void*)handler58;OwnFrame58=(DWORD)&frame;J58[21]=OwnFrame58;
 if(persist58()<0){Errors58|=4;goto release;}
 __asm__ __volatile__("movl %0,%%fs:0"::"r"(&frame):"memory");
 for(DWORD arithmetic=2;arithmetic<4&&!Errors58;arithmetic++)for(DWORD kind=0;kind<1&&!Errors58;kind++)for(DWORD version=0;version<3&&!Errors58;version++){
  DWORD id=(arithmetic-2)*3+version,a=64+id*128;void*user=0;DWORD bytes=8192;NTSTATUS alloc=0,freed=0;
  Kind58=kind;Version58=version;Seed58=Operands58[arithmetic];Value58=Values58[arithmetic];Length58=4;
  if(kind){alloc=ZwAllocateVirtualMemory((void*)-1,&user,0,&bytes,0x3000,kind>=3?2:4);if(alloc<0||!user){Errors58|=8;J58[a+99]=(DWORD)alloc;break;}}
  KernelTarget58[0]=Value58;KernelTarget58[1]=0x87654321;
  Target58=kind==0?(DWORD)KernelTarget58:(DWORD)user+(kind==2?4094:32);
  if(kind==1||kind==2)*(volatile DWORD*)Target58=Value58;
  if(kind>=3){volatile BYTE t=*(volatile BYTE*)Target58;(void)t;}
  DWORD before=*(volatile DWORD*)Target58;
  Fn58=(DWORD)(pool+version*160);SourceFlags58=(EntryFlags58&~(0x8d5|0x400|0x100|0x10000))|2|InputFlags58[arithmetic];
  SourceFlags58|=0x100;
  J58[a]=id;J58[a+1]=version;J58[a+2]=Seed58;J58[a+3]=kind;J58[a+4]=Target58;J58[a+5]=Length58;
  J58[a+6]=SourceFlags58;J58[a+7]=before;J58[a+98]=(DWORD)user;J58[a+99]=(DWORD)alloc;J58[25]=a;
  Ready58=Stopped58=0;J58[a+105]=TraceCount58;Active58=1;Thrown58=0;invoke58();Active58=0;J58[a+106]=TraceCount58;J58[a+107]=Stopped58;J58[a+108]=Ready58;if(Stopped58!=1||Ready58!=1)Errors58|=0x400;
  J58[a+8]=Thrown58;J58[a+9]=Source58;J58[a+10]=base+0x356d4;J58[a+11]=Fn58;
  for(DWORD k=0;k<9;k++)J58[a+12+k]=FinalOut58[k];
  for(DWORD k=0;k<32;k++)J58[a+30+k]=Snapshot58[k];
  J58[a+71]=*(volatile DWORD*)Target58;J58[a+72]=KernelTarget58[1];J58[a+73]=KernelTarget58[0];J58[a+75]=Value58;J58[a+76]=arithmetic;
  if(Thrown58!=(kind>=3))Errors58|=16;
  __asm__ __volatile__("movl %%fs:0,%0":"=r"(now));J58[a+74]=now;if(now!=OwnFrame58)Errors58|=32;
  if(user){DWORD z=0;freed=ZwFreeVirtualMemory((void*)-1,&user,&z,0x8000);if(freed<0)Errors58|=64;}
  J58[a+100]=(DWORD)freed;J58[a+101]=(DWORD)user;J58[4]++;J58[1]=Errors58;
 }
 __asm__ __volatile__("movl %0,%%fs:0"::"r"(previous):"memory");
 __asm__ __volatile__("movl %%fs:0,%0":"=r"(now));J58[23]=now;if(now!=previous)Errors58|=128;
 release:if(pool){
  for(DWORD k=0;k<480;k++)if(((volatile BYTE*)pool)[k]!=((volatile BYTE*)(J58+900))[k])Errors58|=256;
  ExFreePool(pool);J58[31]=1;
 }
 finish:J58[1]=Errors58;J58[2]=0x58c0d00d;persist58();return (NTSTATUS)0xc0000001;
}
