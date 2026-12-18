"""Owned SEH recovery experiment: projected logical context and original-op resume."""
from v48_common import *
import inspect
import build_component_v44_r3 as builder
def main():
    header=(ROOT/'interlocked_user_v45.h').read_text().replace('record.handler=(void*)exception44','record.handler=(void*)exception48')
    header=header.replace('pushl $0x246;popfl;call *_api44','pushl _entry_flags48;popfl;pushfl;popl _observed_entry_flags48;call *_api44')
    put(ROOT/'interlocked_recovery_v48.h',header.encode())
    prefix=(ROOT/'domains_v47_r3.c').read_text().split('void WINAPI entry(void)')[0]
    injected=r'''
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
'''
    prefix=prefix.replace('#include "interlocked_user_v45.h"',injected+'\n#include "interlocked_recovery_v48.h"')
    extra=r'''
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
'''
    put(ROOT/'recovery_v48_r2.c',(prefix+extra).encode())
    body=inspect.getsource(builder.main).replace('component-lab-r3','recovery-lab-r2')
    for a,b in [("ROOT/'component_atomic_v44_r3.c'","ROOT/'recovery_v48_r2.c'"),("OUT/'sources'","REF/'sources'"),("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'"),("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'"),("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_recovery_v48.h'"),("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)")]:body=body.replace(a,b)
    body=body.replace('trials=60','trials=96').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(builder.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<v48 owned-SEH recovery experiment>','exec'),scope);scope['main']()
    emit('recovery-contract-r2.json',dict(source_sha256=sha(ROOT/'recovery_v48_r2.c'),cases=96,original_instruction_recovery=True,shadow_context_recorded_separately=True,
        owned_allocation_lifetime_until_completion=True,concurrent_free_or_protection_change_tested=False,
        before_publication_fault_path_assumed_from_exact_existing_bridge=True,arbitrary_outer_SEH_chain_certified=False,global_export_replacement=False))
if __name__=='__main__':main()
