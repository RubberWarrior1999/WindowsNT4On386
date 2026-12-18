#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
static volatile DWORD *S;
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

static volatile DWORD __attribute__((used)) saved46,api46,argc46,seed46,alias46,target46;
static volatile DWORD __attribute__((used)) returned46,word46,ebx46,edx46,flags46;
static volatile LONG __attribute__((used)) control46;
static __attribute__((naked,noinline)) void invoke46(void){__asm__ volatile(
 "pushfl;pushal;movl %esp,_saved46;subl $128,%esp;"
 "leal -12(%esp),%eax;cmpl $2,_argc46;jne 1f;subl $4,%eax;1:"
 "cmpl $0,_alias46;jne 2f;movl $_control46,%eax;2:"
 "movl %eax,_target46;movl _seed46,%edx;movl %edx,(%eax);"
 "cmpl $2,_argc46;jne 3f;pushl $7;3:pushl _target46;"
 "movl $0x13572468,%ebx;movl $0x24681357,%edx;pushl $0x246;popfl;"
 "call *_api46;movl %eax,_returned46;movl %ebx,_ebx46;movl %edx,_edx46;"
 "pushfl;popl _flags46;movl _target46,%eax;movl (%eax),%eax;movl %eax,_word46;"
 "movl _saved46,%esp;popal;popfl;ret");}
void WINAPI entry(void){
 HANDLE mapping;HMODULE k;DWORD op,v,a,n,i=0,j,issues=0,delta,want,expected_return;
 DWORD seeds[3]={0,42,0xffffffff};
 mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");
 if(!mapping)ExitProcess(0x46000001);
 S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);
 if(!S)ExitProcess(0x46000002);
 k=GetModuleHandleA("KERNEL32.DLL");
 original_inc44=(unary44)GetProcAddress(k,"InterlockedIncrement");
 original_dec44=(unary44)GetProcAddress(k,"InterlockedDecrement");
 original_add44=(binary44)GetProcAddress(k,"InterlockedExchangeAdd");
 cas44=(cas_type44)GetProcAddress(k,"InterlockedCompareExchange");
 if(!original_inc44||!original_dec44||!original_add44||!cas44)ExitProcess(0x46000003);
 for(op=0;op<3;op++)for(a=0;a<2;a++)for(v=0;v<2;v++)for(n=0;n<3;n++){
  S[1]=900+op;argc46=op==2?2:1;alias46=a;seed46=seeds[n];
  api46=op==0?(DWORD)(v?fast_inc44:original_inc44):op==1?(DWORD)(v?fast_dec44:original_dec44):(DWORD)(v?fast_add44:original_add44);
  invoke46();delta=op==0?1:op==1?0xffffffff:7;want=seeds[n]+delta;
  expected_return=op==2?seeds[n]:want;
  j=128+i*16;S[j]=op;S[j+1]=a;S[j+2]=v;S[j+3]=seeds[n];S[j+4]=returned46;
  S[j+5]=word46;S[j+6]=ebx46;S[j+7]=edx46;S[j+8]=flags46;S[j+9]=target46;
  S[j+10]=want;S[j+11]=expected_return;
  S[j+12]=(word46==want&&returned46==expected_return&&ebx46==0x13572468&&edx46==0x24681357);
  if(!a||!v){if(!S[j+12])issues++;}
  else if(S[j+12]||word46!=0x13572468+delta||ebx46!=0x13572468+delta)issues++;
  i++;S[10]=i;
 }
 S[11]=issues;S[3]=issues?0x46000004:0;S[2]=issues?0x43b0bad0:0x43b0d00d;S[1]=990;
 Sleep(5000);ExitProcess(issues?1:0);
}
