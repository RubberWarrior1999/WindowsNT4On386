"""New owned-process tests and one-save CAS helper; never patches OS exports."""
from v47_common import *
import inspect
import build_component_v44_r3 as builder

def main():
    prefix=(ROOT/'component_atomic_v45.c').read_text().split('void WINAPI entry(void)')[0]
    extra=r'''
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
static BOOL save47(void){HANDLE f;DWORD n;f=CreateFileA("C:\\WINNT\\TEMP\\V47DATA.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE)return FALSE;if(!WriteFile(f,J,sizeof(J),&n,0)||n!=sizeof(J)||!FlushFileBuffers(f)){CloseHandle(f);return FALSE;}CloseHandle(f);return TRUE;}
void WINAPI entry(void){HANDLE map;HMODULE k;BOOL ok;
 map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x47000001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x47000002);
 k=GetModuleHandleA("KERNEL32.DLL");original_inc44=(unary44)GetProcAddress(k,"InterlockedIncrement");original_dec44=(unary44)GetProcAddress(k,"InterlockedDecrement");original_add44=(binary44)GetProcAddress(k,"InterlockedExchangeAdd");cas44=(cas_type44)GetProcAddress(k,"InterlockedCompareExchange");
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x4700da7a;
 ok=domains47();J[1]=cases47;J[2]=normal_errors47;J[3]=ok;if(ok){ok=faults47();J[4]=cases47;J[5]=ok;}if(ok){ok=history47();J[6]=ok;}if(ok){ok=timing47();J[7]=ok;}
 J[8]=ok&&!normal_errors47;J[9]=0x4700d00d;J[25]=cases47;S[11]=normal_errors47;S[3]=J[8]?0:0x47000003;if(!save47())S[3]=0x47000004;S[2]=S[3]?0x43b0bad0:0x43b0d00d;S[1]=1190;Sleep(5000);ExitProcess(S[3]?1:0);
}
'''
    # r2 reached the final marker but the seed did not contain WINNT/TEMP.
    # Preserve that failed persistence attempt and use the private FAT root.
    extra=extra.replace('C:\\\\WINNT\\\\TEMP\\\\V47DATA.BIN','C:\\\\V47DATA.BIN')
    put(ROOT/'domains_v47_r3.c',(prefix+extra).encode())
    body=inspect.getsource(builder.main).replace('component-lab-r3','domain-lab-r3')
    for a,b in [("ROOT/'component_atomic_v44_r3.c'","ROOT/'domains_v47_r3.c'"),("OUT/'sources'","REF/'sources'"),("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'"),("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'"),("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_user_v45.h'"),("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)")]:body=body.replace(a,b)
    body=body.replace('trials=60','trials=243').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(builder.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<v47 private domain harness>','exec'),scope);scope['main']()
    emit('domain-contract-r3.json',dict(source_sha256=sha(ROOT/'domains_v47_r3.c'),normal_cases=180,fault_cases=63,
        variants=['original','v45-two-save','v47-one-save'],domains=['global','heap','shared-two-aliases','private-committed','valid-caller-local'],
        existing_CAS_bridge_required=True,new_save_count=1,old_v45_save_count=2,original_API_export_replacements=0,
        fault_contexts_not_assumed_equivalent=True,shared_history_returns=1024,conditional_five_profile_stability_not_yet_certified=True))

if __name__=='__main__':main()
