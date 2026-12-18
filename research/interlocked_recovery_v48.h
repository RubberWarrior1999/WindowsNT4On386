/* Bounded resident-RW component prototype. Does not replace KERNEL32 exports. */
typedef LONG(WINAPI* unary44)(volatile LONG*);
typedef LONG(WINAPI* binary44)(volatile LONG*,LONG);
typedef LONG(WINAPI* cas_type44)(volatile LONG*,LONG,LONG);
static cas_type44 cas44 __attribute__((used));
static unary44 original_inc44,original_dec44;
static binary44 original_add44;
static volatile DWORD api44 __attribute__((used)),argc44 __attribute__((used));
void apiend44(void);
static __attribute__((naked,noinline)) LONG WINAPI fast_inc44(volatile LONG*p){__asm__ volatile("pushl %ebx;pushl %edx;movl 12(%esp),%ecx;movl (%ecx),%ebx;1:leal 1(%ebx),%edx;pushl %ebx;pushl %edx;pushl %ecx;call *_cas44;cmpl %ebx,%eax;je 2f;movl %eax,%ebx;movl 12(%esp),%ecx;jmp 1b;2:movl 12(%esp),%ecx;addl $1,%eax;popl %edx;popl %ebx;ret $4;");}
static __attribute__((naked,noinline)) LONG WINAPI fast_dec44(volatile LONG*p){__asm__ volatile("pushl %ebx;pushl %edx;movl 12(%esp),%ecx;movl (%ecx),%ebx;1:leal -1(%ebx),%edx;pushl %ebx;pushl %edx;pushl %ecx;call *_cas44;cmpl %ebx,%eax;je 2f;movl %eax,%ebx;movl 12(%esp),%ecx;jmp 1b;2:movl 12(%esp),%ecx;subl $1,%eax;cmc;popl %edx;popl %ebx;ret $4;");}
static __attribute__((naked,noinline)) LONG WINAPI fast_add44(volatile LONG*p,LONG value){__asm__ volatile("pushl %ebx;pushl %edx;movl 12(%esp),%ecx;movl (%ecx),%ebx;1:movl 16(%esp),%edx;addl %ebx,%edx;pushl %ebx;pushl %edx;pushl %ecx;call *_cas44;cmpl %ebx,%eax;je 2f;movl %eax,%ebx;movl 12(%esp),%ecx;jmp 1b;2:movl 12(%esp),%ecx;movl %eax,%edx;addl 16(%esp),%edx;popl %edx;popl %ebx;ret $8;");}
static __attribute__((naked,noinline)) void invoke_api44(void){__asm__ volatile(
 "pushfl;pushal;movl %esp,_saved44;cmpl $2,_argc44;jne 1f;pushl _input44;1:pushl _target44;movl $0x13572468,%ebx;movl $0x24681357,%edx;movl $0x31415926,%esi;movl $0x27182818,%edi;movl $0x12345678,%ebp;movl $0x11223344,%eax;movl $0x77889900,%ecx;pushl _entry_flags48;popfl;pushfl;popl _observed_entry_flags48;call *_api44;.globl _apiend44;_apiend44:int3;jmp _resume44;");}

static void run_api44(void){SEH44 record;DWORD i;for(i=0;i<16;i++){observed44[i]=0;fault44[i]=0;}faults44=completed44=0;stop44=(DWORD)apiend44;
 record.handler=(void*)exception48;__asm__ volatile("movl %%fs:0,%0":"=r"(record.previous));__asm__ volatile("movl %0,%%fs:0"::"r"(&record):"memory");invoke_api44();__asm__ volatile("movl %0,%%fs:0"::"r"(record.previous):"memory");}
static volatile LONG counter_api44;
static unary44 selected_inc44,selected_dec44;static binary44 selected_add44;
static DWORD WINAPI worker_api44(void*arg){DWORD i;(void)arg;for(i=0;i<512;i++){selected_inc44(&counter_api44);selected_dec44(&counter_api44);selected_add44(&counter_api44,7);}return 0;}
static LONG call_api44(DWORD op,DWORD variant,volatile LONG*p){if(op==3)return cas44(p,*p+1,*p);if(op==0)return (variant?fast_inc44:original_inc44)(p);if(op==1)return (variant?fast_dec44:original_dec44)(p);return (variant?fast_add44:original_add44)(p,7);}
static BOOL interlocked44(void){HMODULE k;DWORD op,v,n,i,b,idx,old,word,checksum,wait;HANDLE threads[4];SYSTEM_INFO info;LARGE_INTEGER begin,end,freq;ULONGLONG ticks;DWORD seeds[6]={0,1,0x7fffffff,0x80000000,0xffffffff,0xfffffffe};
 k=GetModuleHandleA("KERNEL32.DLL");original_inc44=(unary44)GetProcAddress(k,"InterlockedIncrement");original_dec44=(unary44)GetProcAddress(k,"InterlockedDecrement");original_add44=(binary44)GetProcAddress(k,"InterlockedExchangeAdd");cas44=(cas_type44)GetProcAddress(k,"InterlockedCompareExchange");if(!original_inc44||!original_dec44||!original_add44||!cas44)return FALSE;
 GetSystemInfo(&info);S[50]=info.dwProcessorType;selected_inc44=info.dwProcessorType==PROCESSOR_INTEL_386?fast_inc44:original_inc44;selected_dec44=info.dwProcessorType==PROCESSOR_INTEL_386?fast_dec44:original_dec44;selected_add44=info.dwProcessorType==PROCESSOR_INTEL_386?fast_add44:original_add44;
 counter_api44=0;S[55]=VirtualLock((void*)((DWORD)&counter_api44&~4095U),4096);S[51]=S[55]?0:GetLastError();if(!S[55])return FALSE;
 for(op=0;op<3;op++)for(v=0;v<2;v++)for(n=0;n<6;n++){
  S[1]=600+op;counter_api44=seeds[n];target44=(DWORD)&counter_api44;input44=7;argc44=op==2?2:1;
  api44=op==0?(DWORD)(v?fast_inc44:original_inc44):op==1?(DWORD)(v?fast_dec44:original_dec44):(DWORD)(v?fast_add44:original_add44);site44=api44;repair44=0;run_api44();
  idx=2600+(op*12+v*6+n)*20;S[idx]=op;S[idx+1]=v;S[idx+2]=seeds[n];S[idx+3]=counter_api44;S[idx+4]=7;S[idx+5]=completed44;
  for(i=0;i<12;i++)S[idx+6+i]=observed44[i];S[idx+18]=fault44[12];S[idx+19]=target44;
  if(completed44!=1||faults44)return FALSE;
 }
 if(!QueryPerformanceFrequency(&freq))return FALSE;S[8]=freq.LowPart;S[9]=freq.HighPart;
 for(op=0;op<4;op++){
  S[1]=700+op;
  for(v=0;v<2;v++)for(n=0;n<16;n++)call_api44(op,v,&counter_api44);
  for(b=0;b<16;b++){v=(b^(b>>1))&1;counter_api44=0;checksum=0;QueryPerformanceCounter(&begin);for(n=0;n<256;n++)checksum+=call_api44(op,v,&counter_api44);QueryPerformanceCounter(&end);ticks=end.QuadPart-begin.QuadPart;
   idx=3400+(op*16+b)*8;S[idx]=op;S[idx+1]=v;S[idx+2]=b;S[idx+3]=256;S[idx+4]=(DWORD)ticks;S[idx+5]=(DWORD)(ticks>>32);S[idx+6]=counter_api44;S[idx+7]=checksum;S[52]++;
  }
 }
 S[1]=730;counter_api44=0;for(i=0;i<4;i++){threads[i]=CreateThread(0,0,worker_api44,0,0,0);if(!threads[i])return FALSE;}wait=WaitForMultipleObjects(4,threads,TRUE,120000);for(i=0;i<4;i++)CloseHandle(threads[i]);S[53]=wait;S[54]=counter_api44;VirtualUnlock((void*)((DWORD)&counter_api44&~4095U),4096);
 return wait<4&&counter_api44==14336;
}
