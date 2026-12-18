"""Reproduce a private helper's stack-alias counterexample in an owned process."""
from v44_common import ROOT, read, sha, put, pe, Path, json, os, sys, struct
import inspect
import build_component_v44_r3 as builder

OUT = ROOT / 'performance-v46'
REF = ROOT / 'performance-v44'

def emit(name, value):
    put(OUT / name, (json.dumps(value, indent=2) + '\n').encode())

def main():
    OUT.mkdir(exist_ok=True)
    header = (ROOT / 'interlocked_user_v45.h').read_text()
    helpers = header[:header.index('static __attribute__((naked,noinline)) void invoke_api44')]
    source = r'''#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0400
#include <windows.h>
static volatile DWORD *S;
''' + helpers + r'''
static volatile DWORD saved46,api46,argc46,seed46,alias46,target46;
static volatile DWORD returned46,word46,ebx46,edx46,flags46;
static volatile LONG control46;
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
'''
    # All asm-only globals must survive GCC's dead-data elimination.
    source = source.replace('static volatile DWORD saved46', 'static volatile DWORD __attribute__((used)) saved46')
    source = source.replace('static volatile DWORD returned46', 'static volatile DWORD __attribute__((used)) returned46')
    source = source.replace('static volatile LONG control46', 'static volatile LONG __attribute__((used)) control46')
    put(ROOT / 'stack_alias_v46.c', source.encode())
    body = inspect.getsource(builder.main)
    body = body.replace('component-lab-r3', 'alias-lab')
    body = body.replace("ROOT/'component_atomic_v44_r3.c'", "ROOT/'stack_alias_v46.c'")
    body = body.replace("OUT/'sources'", "REF/'sources'")
    body = body.replace("OUT/'sources/csrsrv.dll'", "REF/'sources/csrsrv.dll'")
    body = body.replace("OUT/'sources/kernel32.dll'", "REF/'sources/kernel32.dll'")
    body = body.replace("ROOT/'interlocked_user_v44_r3.h'", "ROOT/'interlocked_user_v45.h'")
    body = body.replace("(ROOT/'superopt-v43/workload-lab-r5'/name)", "(REF/'component-lab-r3'/name)")
    body = body.replace('trials=60', 'trials=36').replace('source_windows=[0x2179,0x21c6,0x21da]', 'source_windows=[]')
    scope = dict(builder.__dict__, OUT=OUT, REF=REF, emit=emit)
    exec(compile(body, '<isolated stack-alias diagnostic builder>', 'exec'), scope)
    scope['main']()
    emit('stack-alias-contract.json', dict(
        source_sha256=sha(ROOT/'stack_alias_v46.c'), helper_header_sha256=sha(ROOT/'interlocked_user_v45.h'),
        cases=36, operations=['Increment','Decrement','ExchangeAdd'], seeds=[0,42,0xffffffff],
        domains=['disjoint static DWORD','DWORD at helper entry ESP-4'],
        control_expected_pass=27, alias_expected_counterexamples=9,
        kernel_and_export_replacements=0, original_case_state_restored=True,
        scope='owned process scratch stack, no external process input or global patch'))

if __name__ == '__main__': main()
