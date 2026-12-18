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
static __attribute__((naked,noinline,used)) void invoke44(void){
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

static volatile DWORD entry_flags48 __attribute__((used)),observed_entry_flags48 __attribute__((used));
static DWORD op48,variant48,policy48,epoch48,expected_epoch48,repair_count48,projected48;
static BYTE*region48;static DWORD raw48[16],logical48[16];
static void project48(CONTEXT*c){
 c->Eip=(DWORD)GetModuleHandleA("KERNEL32.DLL")+(op48==0?0x511a:op48==1?0x512e:0x5169);
 c->Eax=op48==0?1:op48==1?0xffffffff:input44;c->Ecx=target44;c->Edx=0x24681357;c->Ebx=0x13572468;
 c->Ebp=0x12345678;c->Esi=0x31415926;c->Edi=0x27182818;c->Esp=saved44-4*(op48==2?2:1)-4;c->EFlags=observed_entry_flags48|0x10000;
}
static LONG __cdecl exception48(EXCEPTION_RECORD*e,void*frame,CONTEXT*c,void*dispatcher){
 CONTEXT logical;DWORD old;(void)frame;(void)dispatcher;
 if(e->ExceptionCode==EXCEPTION_BREAKPOINT&&(DWORD)e->ExceptionAddress==stop44){capture44(observed44,c);completed44++;c->Eip=(DWORD)resume44;c->Esp=saved44;return 0;}
 if(e->ExceptionCode==EXCEPTION_ACCESS_VIOLATION||e->ExceptionCode==EXCEPTION_GUARD_PAGE||((e->ExceptionCode==0xc000001d||e->ExceptionCode==0xc000001e)&&(DWORD)e->ExceptionAddress==site44)){
  faults44++;capture44(raw48,c);raw48[12]=e->ExceptionCode;raw48[13]=e->NumberParameters;raw48[14]=e->NumberParameters?e->ExceptionInformation[0]:0xffffffff;raw48[15]=e->NumberParameters>1?e->ExceptionInformation[1]:0;
  logical=*c;if(variant48==2){project48(&logical);projected48=1;}capture44(logical48,&logical);logical48[12]=raw48[12];logical48[13]=raw48[13];logical48[14]=raw48[14];logical48[15]=raw48[15];
  if(policy48&&epoch48==expected_epoch48&&repair_count48==0){
   if(VirtualProtect(region48,8192,PAGE_READWRITE,&old)){repair_count48++;if(variant48==2)*c=logical;return 0;}
  }
  c->Eip=(DWORD)resume44;c->Esp=saved44;return 0;
 }
 return 1;
}

#include "interlocked_recovery_v48.h"

static __attribute__((naked,noinline)) LONG WINAPI lean_inc47(volatile LONG*p){__asm__ volatile(
 "pushl %edx;movl 8(%esp),%ecx;movl (%ecx),%eax;1:leal 1(%eax),%edx;pushl %eax;pushl %edx;pushl %ecx;call *_cas44;leal -1(%edx),%edx;cmpl %edx,%eax;jne 1b;addl $1,%eax;popl %edx;ret $4;");}
static __attribute__((naked,noinline)) LONG WINAPI lean_dec47(volatile LONG*p){__asm__ volatile(
 "pushl %edx;movl 8(%esp),%ecx;movl (%ecx),%eax;1:leal -1(%eax),%edx;pushl %eax;pushl %edx;pushl %ecx;call *_cas44;leal 1(%edx),%edx;cmpl %edx,%eax;jne 1b;subl $1,%eax;cmc;popl %edx;ret $4;");}
static __attribute__((naked,noinline)) LONG WINAPI lean_add47(volatile LONG*p,LONG value){__asm__ volatile(
 "pushl %edx;movl 8(%esp),%ecx;movl (%ecx),%eax;1:movl 12(%esp),%edx;addl %eax,%edx;pushl %eax;pushl %edx;pushl %ecx;call *_cas44;subl 12(%esp),%edx;cmpl %edx,%eax;jne 1b;movl %eax,%edx;addl 12(%esp),%edx;popl %edx;ret $8;");}
static DWORD J[32768],cases47,normal_errors47;
static volatile LONG global47;
static DWORD api47(DWORD op,DWORD v){return op==0?(DWORD)(v==2?lean_inc47:v==1?fast_inc44:original_inc44):op==1?(DWORD)(v==2?lean_dec47:v==1?fast_dec44:original_dec44):(DWORD)(v==2?lean_add47:v==1?fast_add44:original_add44);}
static void record47(DWORD mode,DWORD domain,DWORD op,DWORD v,DWORD seed,volatile LONG*p,DWORD extra_issue){
 DWORD at=64+cases47*40,i,delta=op==0?1:op==1?0xffffffff:7,word=0,issue=extra_issue;
 if(p)word=*p;
 if(!mode){if(completed44!=1||faults44||word!=seed+delta)issue|=1;
  if(observed44[0]!=(op==2?seed:seed+delta)||observed44[1]!=(DWORD)p||observed44[2]!=0x24681357||observed44[3]!=0x13572468||observed44[5]!=0x12345678||observed44[6]!=0x31415926||observed44[7]!=0x27182818)issue|=2;
  if(domain==4&&(DWORD)p<saved44+4)issue|=4;
  if(issue)normal_errors47++;
 }
 J[at]=mode;J[at+1]=domain;J[at+2]=op;J[at+3]=v;J[at+4]=seed;J[at+5]=delta;J[at+6]=word;J[at+7]=completed44;J[at+8]=faults44;J[at+9]=issue;J[at+10]=saved44-4*argc44-4;J[at+11]=(DWORD)p;
 for(i=0;i<12;i++)J[at+12+i]=observed44[i];for(i=0;i<16;i++)J[at+24+i]=fault44[i];cases47++;S[10]=cases47;
}
static BOOL domains47(void){
 DWORD d,op,v,n,seed[4]={0,42,0x7fffffff,0xffffffff},lock;volatile LONG local47=0,*p;HANDLE heap,map=0;void*mem=0,*alias=0;
 heap=HeapCreate(0,4096,0);if(!heap)return FALSE;
 for(d=0;d<5;d++){
  p=&global47;
  if(d==1){mem=HeapAlloc(heap,HEAP_ZERO_MEMORY,4096);p=(volatile LONG*)mem;}
  if(d==2){map=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,4096,0);mem=MapViewOfFile(map,FILE_MAP_READ|FILE_MAP_WRITE,0,0,4096);alias=MapViewOfFile(map,FILE_MAP_READ|FILE_MAP_WRITE,0,0,4096);p=(volatile LONG*)mem;}
  if(d==3){mem=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);p=(volatile LONG*)mem;}
  if(d==4)p=&local47;
  if(!p||(d==2&&!alias))return FALSE;
  *p=0;lock=VirtualLock((void*)((DWORD)p&~4095U),4096);J[10+d]=lock;if(!lock)return FALSE;
  for(op=0;op<3;op++)for(v=0;v<3;v++)for(n=0;n<4;n++){
   *p=seed[n];target44=(DWORD)p;input44=7;argc44=op==2?2:1;api44=api47(op,v);site44=v?api44:(DWORD)GetModuleHandleA("KERNEL32.DLL")+(op==0?0x511a:op==1?0x512e:0x5169);repair44=0;S[1]=1000+d*10+op;
   run_api44();record47(0,d,op,v,seed[n],p,d==2&&*(volatile LONG*)alias!=*p?8:0);
  }
  VirtualUnlock((void*)((DWORD)p&~4095U),4096);
  if(d==1)HeapFree(heap,0,mem);if(d==2){UnmapViewOfFile(alias);UnmapViewOfFile(mem);CloseHandle(map);}if(d==3)VirtualFree(mem,0,MEM_RELEASE);mem=alias=0;
 }
 HeapDestroy(heap);return TRUE;
}
static BOOL faults47(void){
 DWORD scenario,op,v,old,seed=42;BYTE*region;volatile LONG*p;HANDLE section;void*alias,*original;
 for(scenario=0;scenario<7;scenario++)for(op=0;op<3;op++)for(v=0;v<3;v++){
  region=VirtualAlloc(0,12288,MEM_COMMIT|MEM_RESERVE,PAGE_READWRITE);if(!region)return FALSE;p=(volatile LONG*)region;section=0;alias=original=0;
  if(scenario==4){section=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,8192,0);original=MapViewOfFile(section,FILE_MAP_WRITE|FILE_MAP_READ,0,0,8192);if(!original)return FALSE;*(LONG*)original=42;alias=MapViewOfFile(section,FILE_MAP_COPY,0,0,8192);p=alias;if(!p)return FALSE;}
  if(scenario==5)p=(volatile LONG*)(region+4095);
  if(scenario==6)p=0;
  if(p&&scenario!=3)*p=seed;
  if(scenario==0)VirtualProtect(region,4096,PAGE_READONLY,&old);
  if(scenario==1)VirtualProtect(region,4096,PAGE_NOACCESS,&old);
  if(scenario==2)VirtualProtect(region,4096,PAGE_READWRITE|PAGE_GUARD,&old);
  if(scenario==5)VirtualProtect(region+4096,4096,PAGE_NOACCESS,&old);
  target44=(DWORD)p;input44=7;argc44=op==2?2:1;api44=api47(op,v);site44=v?api44:(DWORD)GetModuleHandleA("KERNEL32.DLL")+(op==0?0x511a:op==1?0x512e:0x5169);repair44=0;S[1]=1100+scenario*10+op;
  run_api44();VirtualProtect(region,12288,PAGE_READWRITE,&old);
  record47(1,scenario,op,v,scenario==3?0:seed,p,original&&*(LONG*)original!=42?16:0);
  if(original){UnmapViewOfFile(alias);UnmapViewOfFile(original);CloseHandle(section);}VirtualFree(region,0,MEM_RELEASE);
 }
 return TRUE;
}
static volatile LONG *shared47;static HANDLE start47;
static DWORD WINAPI worker47(void*arg){DWORD i,id=(DWORD)arg;WaitForSingleObject(start47,INFINITE);for(i=0;i<256;i++){J[22000+id*256+i]=selected_inc44(shared47);if((i&7)==0)Sleep(0);}return 0;}
static BOOL history47(void){HANDLE map,threads[4];DWORD i,wait,value;static DWORD seen[1025];SYSTEM_INFO info;
 map=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,4096,0);shared47=MapViewOfFile(map,FILE_MAP_READ|FILE_MAP_WRITE,0,0,4096);if(!shared47)return FALSE;
 *shared47=0;if(!VirtualLock((void*)shared47,4096))return FALSE;GetSystemInfo(&info);J[21]=info.dwProcessorType;selected_inc44=info.dwProcessorType==PROCESSOR_INTEL_386?lean_inc47:original_inc44;
 start47=CreateEventA(0,TRUE,FALSE,0);if(!start47)return FALSE;
 for(i=0;i<4;i++){threads[i]=CreateThread(0,0,worker47,(void*)i,0,0);if(!threads[i])return FALSE;}SetEvent(start47);wait=WaitForMultipleObjects(4,threads,TRUE,180000);J[22]=wait;J[23]=*shared47;
 for(i=0;i<1025;i++)seen[i]=0;for(i=0;i<1024;i++){value=J[22000+i];if(value<1||value>1024)J[24]++;else seen[value]++;}for(i=1;i<=1024;i++)if(seen[i]!=1)J[24]++;
 for(i=0;i<4;i++)CloseHandle(threads[i]);CloseHandle(start47);VirtualUnlock((void*)shared47,4096);UnmapViewOfFile((void*)shared47);CloseHandle(map);return wait<4&&J[23]==1024&&J[24]==0;
}
static LONG timing_call47(DWORD op,DWORD v,volatile LONG*p){if(op==3)return cas44(p,*p+1,*p);if(op==0)return(v?lean_inc47:original_inc44)(p);if(op==1)return(v?lean_dec47:original_dec44)(p);return(v?lean_add47:original_add44)(p,7);}
static BOOL timing47(void){DWORD op,v,n,b,at,checksum;LARGE_INTEGER f,a,z;ULONGLONG ticks;
 if(!QueryPerformanceFrequency(&f))return FALSE;J[30]=f.LowPart;J[31]=f.HighPart;if(!VirtualLock((void*)((DWORD)&global47&~4095U),4096))return FALSE;
 for(op=0;op<4;op++){for(v=0;v<2;v++)for(n=0;n<16;n++)timing_call47(op,v,&global47);
  for(b=0;b<16;b++){v=(b^(b>>1))&1;global47=0;checksum=0;QueryPerformanceCounter(&a);for(n=0;n<256;n++)checksum+=timing_call47(op,v,&global47);QueryPerformanceCounter(&z);ticks=z.QuadPart-a.QuadPart;at=20000+(op*16+b)*8;J[at]=op;J[at+1]=v;J[at+2]=b;J[at+3]=256;J[at+4]=(DWORD)ticks;J[at+5]=(DWORD)(ticks>>32);J[at+6]=global47;J[at+7]=checksum;}
 }VirtualUnlock((void*)((DWORD)&global47&~4095U),4096);return TRUE;
}
static BOOL save47(void){HANDLE f;DWORD n;f=CreateFileA("C:\\V47DATA.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE)return FALSE;if(!WriteFile(f,J,sizeof(J),&n,0)||n!=sizeof(J)||!FlushFileBuffers(f)){CloseHandle(f);return FALSE;}CloseHandle(f);return TRUE;}

static DWORD R48[32768],count48,issues48;
static BOOL cases48(void){DWORD op,v,s,fi,repair,old,at,i,seed,word;HANDLE section;void*alias,*original;MEMORY_BASIC_INFORMATION before,after;volatile LONG*p;
 for(op=0;op<3;op++)for(v=0;v<2;v++)for(s=0;s<5;s++)for(fi=0;fi<2;fi++)for(repair=0;repair<(s<3?2:1);repair++){
  op48=op;variant48=v?2:0;policy48=repair;expected_epoch48=epoch48=0x48001234;repair_count48=projected48=0;
  for(i=0;i<16;i++)raw48[i]=logical48[i]=0;
  region48=VirtualAlloc(0,12288,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);if(!region48)return FALSE;p=(volatile LONG*)region48;section=0;alias=original=0;seed=s==4?0:42;
  if(s==3){section=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,8192,0);original=MapViewOfFile(section,FILE_MAP_WRITE|FILE_MAP_READ,0,0,8192);if(!original)return FALSE;*(LONG*)original=42;alias=MapViewOfFile(section,FILE_MAP_COPY,0,0,8192);p=alias;if(!p)return FALSE;}
  if(s!=4)*p=seed;
  if(s==0)VirtualProtect(region48,4096,PAGE_READONLY,&old);if(s==1)VirtualProtect(region48,4096,PAGE_NOACCESS,&old);if(s==2)VirtualProtect(region48,4096,PAGE_READWRITE|PAGE_GUARD,&old);
  VirtualQuery((void*)p,&before,sizeof(before));target44=(DWORD)p;input44=7;argc44=op==2?2:1;api44=api47(op,variant48);site44=(DWORD)GetModuleHandleA("KERNEL32.DLL")+(op==0?0x511a:op==1?0x512e:0x5169);entry_flags48=fi?0xad7:0x246;
  S[1]=1300+s*10+op;run_api44();VirtualQuery((void*)p,&after,sizeof(after));VirtualProtect(region48,12288,PAGE_READWRITE,&old);word=*p;
  at=64+count48*64;R48[at]=op;R48[at+1]=variant48;R48[at+2]=s;R48[at+3]=observed_entry_flags48;R48[at+4]=repair;R48[at+5]=seed;R48[at+6]=word;R48[at+7]=completed44;R48[at+8]=faults44;R48[at+9]=repair_count48;R48[at+10]=projected48;R48[at+11]=epoch48;R48[at+12]=before.Protect;R48[at+13]=after.Protect;R48[at+14]=saved44-4*argc44-4;R48[at+15]=target44;
  for(i=0;i<16;i++){R48[at+16+i]=raw48[i];R48[at+32+i]=logical48[i];}for(i=0;i<12;i++)R48[at+48+i]=observed44[i];R48[at+60]=original?*(LONG*)original:0;
  if((s<3&&!repair&&(completed44||faults44!=1||word!=seed))||((s>=3||repair)&&(completed44!=1||word!=seed+(op==0?1:op==1?0xffffffff:7)))||(original&&*(LONG*)original!=42))issues48++;
  count48++;S[10]=count48;if(original){UnmapViewOfFile(alias);UnmapViewOfFile(original);CloseHandle(section);}VirtualFree(region48,0,MEM_RELEASE);
 }
 return TRUE;
}
static BOOL save48(void){HANDLE f;DWORD n;f=CreateFileA("C:\\V48RECOV.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(f,R48,sizeof(R48),&n,0)&&n==sizeof(R48)&&FlushFileBuffers(f);CloseHandle(f);return ok;}
void WINAPI entry(void){HANDLE map;HMODULE k;BOOL ok;
 map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x48010001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x48010002);
 k=GetModuleHandleA("KERNEL32.DLL");original_inc44=(unary44)GetProcAddress(k,"InterlockedIncrement");original_dec44=(unary44)GetProcAddress(k,"InterlockedDecrement");original_add44=(binary44)GetProcAddress(k,"InterlockedExchangeAdd");cas44=(cas_type44)GetProcAddress(k,"InterlockedCompareExchange");
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);R48[0]=0x4801da7a;ok=cases48();R48[1]=count48;R48[2]=issues48;R48[3]=ok;R48[4]=0x4801d00d;S[3]=ok&&!issues48?0:0x48010003;if(!save48())S[3]=0x48010004;S[11]=issues48;S[2]=S[3]?0x43b0bad0:0x43b0d00d;S[1]=1390;Sleep(5000);ExitProcess(S[3]?1:0);
}
