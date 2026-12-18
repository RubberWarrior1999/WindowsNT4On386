#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
static volatile DWORD*S;
static volatile DWORD site44,target44,input44,saved44,stop44,repair44,faults44,completed44;
static volatile DWORD observed44[16],fault44[16];
static DWORD records44,errors44;
static const BYTE old44[3][5]={{0xf0,0x0f,0xc1,0x01,0x48},{0xf0,0x0f,0xc1,0x01,0x40},{0xf0,0x0f,0xc1,0x01,0x40}};
static const BYTE new44[3][5]={{0xf0,0xff,0x4c,0x21,0x00},{0xf0,0x83,0x41,0x00,0x01},{0xf0,0x83,0x41,0x00,0x01}};
static DWORD rvas44[3]={0x2179,0x21c6,0x21da};

void resume44(void);
static __attribute__((naked,noinline)) void invoke44(void){
 __asm__ volatile("pushfl;pushal;movl %esp,_saved44;movl _target44,%ecx;movl _input44,%eax;movl $0x13572468,%ebx;movl $0x24681357,%edx;movl $0x31415926,%esi;movl $0x27182818,%edi;movl $0x12345678,%ebp;pushl $0x246;popfl;jmp *_site44;.globl _resume44;_resume44:popal;popfl;ret");
}
static void capture44(volatile DWORD*out,CONTEXT*c){out[0]=c->Eax;out[1]=c->Ecx;out[2]=c->Edx;out[3]=c->Ebx;out[4]=c->Esp;out[5]=c->Ebp;out[6]=c->Esi;out[7]=c->Edi;out[8]=c->EFlags;out[9]=c->Eip;out[10]=c->SegCs;out[11]=c->SegSs;}
static LONG __cdecl exception44(EXCEPTION_RECORD*e,void*frame,CONTEXT*c,void*dispatcher){
 DWORD p,ok;(void)frame;(void)dispatcher;
 if(e->ExceptionCode==EXCEPTION_BREAKPOINT&&(DWORD)e->ExceptionAddress==stop44){capture44(observed44,c);completed44++;c->Eip=(DWORD)resume44;c->Esp=saved44;return 0;}
 if(e->ExceptionCode==EXCEPTION_ACCESS_VIOLATION||e->ExceptionCode==EXCEPTION_GUARD_PAGE||((e->ExceptionCode==0xc000001d||e->ExceptionCode==0xc000001e)&&(DWORD)e->ExceptionAddress==site44)){
  faults44++;capture44(fault44,c);fault44[12]=e->ExceptionCode;fault44[13]=e->NumberParameters;fault44[14]=e->NumberParameters?e->ExceptionInformation[0]:0xffffffff;fault44[15]=e->NumberParameters>1?e->ExceptionInformation[1]:0;
  if(repair44){ok=VirtualProtect((void*)(target44&~4095U),8192,PAGE_READWRITE,&p);if(ok){c->Eip=site44;return 0;}}
  c->Eip=(DWORD)resume44;c->Esp=saved44;return 0;
 }
 return 1; /* ContinueSearch: unexpected faults are not reported as success. */
}
typedef struct {void*previous;void*handler;} SEH44;
static void run44(void){SEH44 record;DWORD i;for(i=0;i<16;i++){observed44[i]=0;fault44[i]=0;}faults44=completed44=0;
 record.handler=(void*)exception44;__asm__ volatile("movl %%fs:0,%0":"=r"(record.previous));__asm__ volatile("movl %0,%%fs:0"::"r"(&record):"memory");invoke44();__asm__ volatile("movl %0,%%fs:0"::"r"(record.previous):"memory");
}
static BOOL patch44(HMODULE h,DWORD op,DWORD variant){BYTE*p=(BYTE*)h+rvas44[op];DWORD old,i;
 if(!VirtualProtect(p,16,PAGE_EXECUTE_READWRITE,&old))return FALSE;
 for(i=0;i<5;i++)p[i]=(variant?new44[op]:old44[op])[i];p[5]=0xcc;
 if(!FlushInstructionCache(GetCurrentProcess(),p,6))return FALSE;return VirtualProtect(p,16,old,&old);
}
static DWORD one44(DWORD op,DWORD variant,DWORD scenario){
 BYTE*region;DWORD*operand;DWORD old,seed,newvalue=0,source=0,issues=0,n;HANDLE section=0;void*alias=0,*original=0;
 region=(BYTE*)VirtualAlloc(0,12288,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!region)return 0x80000001;
 operand=(DWORD*)region;seed=scenario==1?0x7fffffff:scenario==2?0xffffffff:scenario==7?9:42;
 if(scenario!=8)*operand=seed;else seed=0;
 if(scenario==7){
  section=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,8192,0);if(!section){VirtualFree(region,0,MEM_RELEASE);return 0x80000002;}
  original=MapViewOfFile(section,FILE_MAP_WRITE|FILE_MAP_READ,0,0,8192);if(!original){CloseHandle(section);VirtualFree(region,0,MEM_RELEASE);return 0x80000003;}
  *(DWORD*)original=seed;alias=MapViewOfFile(section,FILE_MAP_COPY,0,0,8192);if(!alias){UnmapViewOfFile(original);CloseHandle(section);VirtualFree(region,0,MEM_RELEASE);return 0x80000004;}
  operand=(DWORD*)alias;
 }
 if(scenario==9){operand=(DWORD*)(region+4095);*operand=seed;VirtualProtect(region+4096,4096,PAGE_NOACCESS,&old);}
 if(scenario==3||scenario==4)VirtualProtect(region,4096,PAGE_READONLY,&old);
 if(scenario==5)VirtualProtect(region,4096,PAGE_NOACCESS,&old);
 if(scenario==6)VirtualProtect(region,4096,PAGE_READWRITE|PAGE_GUARD,&old);
 target44=(DWORD)operand;input44=op?1:0xffffffff;repair44=(scenario==4||scenario==5||scenario==6);run44();
 if(scenario==3||scenario==9){if(completed44||faults44!=1)issues|=1;}
 else {if(completed44!=1)issues|=2;if(scenario>=4&&scenario<=6){if(faults44!=1)issues|=4;}else if(faults44)issues|=8;}
 if(faults44){
  if(fault44[12]==0xc000001d||fault44[12]==0xc000001e)issues|=1024;
  if(fault44[9]!=site44||fault44[0]!=input44||fault44[1]!=target44)issues|=16;
  if(fault44[2]!=0x24681357||fault44[3]!=0x13572468||fault44[5]!=0x12345678||fault44[6]!=0x31415926||fault44[7]!=0x27182818)issues|=32;
 }
 VirtualProtect(region,12288,PAGE_READWRITE,&old);
 newvalue=*operand;
 if(scenario==3||scenario==9){if(newvalue!=seed)issues|=64;}
 else {
  if(newvalue!=seed+input44)issues|=128;
  if(observed44[0]!=(variant?input44:seed+input44)||observed44[1]!=target44||observed44[2]!=0x24681357||observed44[3]!=0x13572468||observed44[5]!=0x12345678||observed44[6]!=0x31415926||observed44[7]!=0x27182818)issues|=256;
 }
 if(original){source=*(DWORD*)original;if(source!=seed)issues|=512;UnmapViewOfFile(alias);UnmapViewOfFile(original);CloseHandle(section);}
 n=128+records44*40;S[n]=op;S[n+1]=variant;S[n+2]=scenario;S[n+3]=seed;S[n+4]=newvalue;S[n+5]=faults44;S[n+6]=completed44;S[n+7]=issues;
 for(n=0;n<16;n++){S[128+records44*40+8+n]=observed44[n];S[128+records44*40+24+n]=fault44[n];}
 records44++;S[10]=records44;VirtualFree(region,0,MEM_RELEASE);return issues;
}
static BOOL heap44(void){HANDLE h;BYTE*p;DWORD i,old;h=HeapCreate(0,4096,0);if(!h)return FALSE;
 for(i=0;i<256;i++){if(!HeapLock(h)||!HeapUnlock(h))return FALSE;p=(BYTE*)HeapAlloc(h,0,128);if(!p)return FALSE;for(old=0;old<128;old++)p[old]=(BYTE)(i+old);if(!HeapFree(h,0,p))return FALSE;}
 S[32]=256;return HeapDestroy(h);
}
#include "interlocked_user_v44_r3.h"
void WINAPI entry(void){HANDLE mapping;HMODULE module;DWORD op,variant,scenario,rc=0,i;char path[MAX_PATH];
 mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x44000001);
 S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x44000002);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);GetSystemDirectoryA(path,MAX_PATH);lstrcatA(path,"\\C44CSR.DLL");module=LoadLibraryA(path);S[20]=(DWORD)module;
 if((DWORD)module!=0x5ff90000){S[3]=GetLastError();S[2]=0x43b0bad0;ExitProcess(0x44000003);}
 for(op=0;op<3;op++){
  site44=(DWORD)module+rvas44[op];stop44=site44+5;
  for(variant=0;variant<2;variant++){
   if(!patch44(module,op,variant)){rc=0x44000004;goto done;}
   S[1]=440+op*20+variant*10;
   for(scenario=0;scenario<10;scenario++){i=one44(op,variant,scenario);if(i)errors44++;S[11]=errors44;}
  }
 }
 S[1]=510;if(!heap44()){rc=0x44000005;goto done;}
 if(!interlocked44()){rc=0x44000006;goto done;}
 done:S[3]=rc;S[2]=rc?0x43b0bad0:0x43b0d00d;S[1]=590;Sleep(5000);ExitProcess(rc);
}
