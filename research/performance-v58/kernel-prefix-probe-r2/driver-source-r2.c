/* Private NT4 CPL0 prefix test. No IDT/MSR/PTE hooks or kernel-image patch. */
typedef unsigned long DWORD;
typedef unsigned short WORD;
typedef unsigned char BYTE;
typedef long NTSTATUS;
typedef struct {WORD Length,MaximumLength;WORD*Buffer;} USTRING58;
typedef struct {DWORD Length;void*Root;USTRING58*Name;DWORD Attributes;void*Security;void*QoS;} OBJECT58;
typedef struct {NTSTATUS Status;DWORD Information;} IOSB58;
typedef struct {DWORD Flags,Dr0,Dr1,Dr2,Dr3,Dr6,Dr7;BYTE Float[112];DWORD Gs,Fs,Es,Ds,Edi,Esi,Ebx,Edx,Ecx,Eax,Ebp,Eip,Cs,EFlags,Esp,Ss;} CONTEXT58;
typedef struct {DWORD Code,Flags,Next,Address,Count,Information[15];} EXCEPTION58;
typedef struct {void*Previous;void*Handler;} SEH58;
#define IMP __declspec(dllimport)
IMP NTSTATUS __stdcall ZwCreateFile(void**,DWORD,OBJECT58*,IOSB58*,void*,DWORD,DWORD,DWORD,DWORD,void*,DWORD);
IMP NTSTATUS __stdcall ZwWriteFile(void*,void*,void*,void*,IOSB58*,void*,DWORD,void*,void*);
IMP NTSTATUS __stdcall ZwFlushBuffersFile(void*,IOSB58*);
IMP NTSTATUS __stdcall ZwClose(void*);
#include "kernel_prefix_units_v58.h"
static DWORD J58[16384],Errors58,Records58,Variant58,Case58,Base58,Active58,Steps58,Ready58,PreviousSEH58;
static DWORD Snapshot58[32];
static volatile DWORD Normal58[32] __attribute__((used));
static volatile DWORD Fn58,SavedSp58,DonePc58,CallPc58,Source58,Seed58,SourceFlags58;
static volatile DWORD Out58[9],SourceOut58[9];
NTSTATUS __stdcall DriverEntry(void*,void*);

static NTSTATUS persist58(void){
 static WORD path[]={ '\\','D','o','s','D','e','v','i','c','e','s','\\','C',':','\\','V','5','8','K','N','0'+PROBE_MODE58,'.','B','I','N',0};
 USTRING58 u={sizeof(path)-2,sizeof(path),path};OBJECT58 a={sizeof(OBJECT58),0,&u,0x40,0,0};IOSB58 io;void*h=0;
 NTSTATUS status=ZwCreateFile(&h,0x100002,&a,&io,0,0x80,1,5,0x60,0,0);
 J58[22]=(DWORD)status;if(status<0)return status;
 status=ZwWriteFile(h,0,0,0,&io,J58,sizeof(J58),0,0);
 if(status>=0&&io.Information!=sizeof(J58))status=(NTSTATUS)0xc0000001;
 if(status>=0)status=ZwFlushBuffersFile(h,&io);
 ZwClose(h);return status;
}

static DWORD __cdecl handler58(EXCEPTION58*r,SEH58*est,CONTEXT58*c,void*dispatcher){
 (void)dispatcher;
 if(!Active58||Records58>=880)return 1;
 if((PROBE_MODE58==1&&r->Code!=0x80000004)||(PROBE_MODE58==2&&r->Code!=0x80000003))return 1;
 DWORD off=c->Eip-Base58,kind=0;
 if(PROBE_MODE58==1){
  if(c->Eip==DonePc58){off=0xffffffff;kind=2;Active58=0;c->EFlags&=~0x100;}
  else if(c->Eip==CallPc58){off=0xfffffffe;kind=1;}
  else{DWORD legal=0;for(DWORD k=0;k<LegalCount58[Variant58];k++)if(off==LegalPC58[Variant58][k])legal=1;
   if(!legal){Errors58|=0x100;c->EFlags&=~0x100;Active58=0;}
   else if(off==125){volatile DWORD*p=(volatile DWORD*)(Source58-168);for(DWORD k=0;k<32;k++)Snapshot58[k]=p[k];Ready58++;}
  }
 }else{
  if(off!=125||r->Address!=c->Eip){Errors58|=0x200;return 1;}
  volatile DWORD*p=(volatile DWORD*)(Source58-168);for(DWORD k=0;k<32;k++)Snapshot58[k]=p[k];Ready58++;
  c->Eip++;Active58=0;kind=3;
 }
 DWORD a=2048+Records58*16;J58[a]=Case58;J58[a+1]=Variant58;J58[a+2]=r->Code;J58[a+3]=off;J58[a+4]=c->EFlags;
 J58[a+5]=c->Eax;J58[a+6]=c->Ecx;J58[a+7]=c->Edx;J58[a+8]=c->Ebx;J58[a+9]=c->Esp;J58[a+10]=c->Ebp;J58[a+11]=c->Esi;J58[a+12]=c->Edi;
 J58[a+13]=c->Cs;J58[a+14]=c->Ss;J58[a+15]=kind;
 if((DWORD)est!=J58[21])Errors58|=0x400;
 if(c->Cs!=8||c->Ss!=0x10)Errors58|=0x800;
 Records58++;Steps58++;if(PROBE_MODE58==1&&Active58)c->EFlags|=0x100;
 return 0;
}

static __attribute__((noinline)) void invoke58(void){__asm__ __volatile__(
 "pushl %%ebx;pushl %%ebp;pushl %%esi;pushl %%edi;movl %%esp,_SavedSp58;"
 "subl $36,%%esp;cld;movl %%esp,_Source58;pushfl;popl _SourceFlags58;movl %%esp,%%edi;movl _Seed58,%%eax;movl $8,%%ecx;rep stosl;"
 "movl _Source58,%%edx;movl _SourceFlags58,%%eax;movl %%eax,32(%%edx);"
 "pushl $4;pushl $0x12345678;pushl _Source58;pushl $0x00400000;movl $2f,_DonePc58;movl $1f,_CallPc58;"
 "movl _Seed58,%%eax;movl $0x22334455,%%ecx;movl $0x33445566,%%edx;movl $0x44556677,%%ebx;movl $0x55667788,%%ebp;movl $0x66778899,%%esi;movl $0x778899aa,%%edi;"
 "pushl _SourceFlags58;"
#if PROBE_MODE58==1
 "orl $0x100,(%%esp);"
#endif
 "popfl;1:call *_Fn58;2:pushfl;pushal;"
 "movl %%esp,%%esi;movl $_Out58,%%edi;movl $9,%%ecx;cld;rep movsl;addl $36,%%esp;"
#if PROBE_MODE58==0
 "movl _Source58,%%esi;subl $168,%%esi;movl $_Normal58,%%edi;movl $32,%%ecx;rep movsl;"
#endif
 "movl _Source58,%%esi;movl $_SourceOut58,%%edi;movl $9,%%ecx;rep movsl;movl _SavedSp58,%%esp;popl %%edi;popl %%esi;popl %%ebp;popl %%ebx;"
 :::"eax","ecx","edx","memory","cc");}

NTSTATUS __stdcall DriverEntry(void*object,void*registry){
 (void)object;(void)registry;volatile SEH58 frame;DWORD previous=0,now=0;
 J58[0]=0x58c05a7a;J58[2]=0x58c00001;J58[5]=(DWORD)DriverEntry;J58[6]=sizeof(CONTEXT58);J58[7]=PROBE_MODE58;
 __asm__ __volatile__("movl %%fs:0,%0":"=r"(previous));PreviousSEH58=previous;J58[20]=previous;
 J58[21]=(DWORD)&frame;frame.Previous=(void*)previous;frame.Handler=(void*)handler58;
 if(sizeof(CONTEXT58)!=204){Errors58|=1;goto finish;}
 if(persist58()<0)return (NTSTATUS)0xc0000001;
 __asm__ __volatile__("movl %0,%%fs:0"::"r"(&frame):"memory");
 for(DWORD seed=0;seed<2&&!Errors58;seed++)for(DWORD version=0;version<3&&!Errors58;version++){
  Case58=seed*3+version;Variant58=version;Seed58=seed?0xffffffff:0;Base58=Fn58=(DWORD)Payload58[version];
  DWORD h=64+Case58*128;J58[h]=Case58;J58[h+1]=version;J58[h+2]=Seed58;J58[h+3]=PROBE_MODE58;J58[h+7]=Records58;J58[h+62]=Base58;
  Steps58=Ready58=0;Active58=PROBE_MODE58!=0;invoke58();Active58=0;
  J58[h+4]=Source58;J58[h+5]=SourceFlags58;J58[h+6]=Steps58;J58[h+17]=Active58;J58[h+18]=Ready58;J58[h+19]=Records58;
  for(DWORD k=0;k<9;k++){J58[h+8+k]=Out58[k];J58[h+52+k]=SourceOut58[k];}
  for(DWORD k=0;k<32;k++)J58[h+20+k]=PROBE_MODE58?Snapshot58[k]:Normal58[k];
  if(PROBE_MODE58&&(!Steps58||Ready58!=1))Errors58|=2;
  __asm__ __volatile__("movl %%fs:0,%0":"=r"(now));if(now!=(DWORD)&frame)Errors58|=4;
  J58[4]++;J58[1]=Errors58;J58[3]=Records58;
  if(Errors58)break;
 }
 __asm__ __volatile__("movl %0,%%fs:0"::"r"(previous):"memory");
 __asm__ __volatile__("movl %%fs:0,%0":"=r"(now));J58[23]=now;if(now!=PreviousSEH58)Errors58|=8;
 finish:J58[1]=Errors58;J58[3]=Records58;J58[2]=0x58c0d00d;persist58();
 /* Deliberate failed initialization: NT unloads this private test image. */
 return (NTSTATUS)0xc0000001;
}
