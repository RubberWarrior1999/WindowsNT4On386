"""Same indirect compiled caller, aligned helpers, ABBA/BAAB, A/A and block lengths."""
from v48_common import *
import inspect
import build_component_v44_r3 as builder
def main():
    header=(ROOT/'interlocked_user_v45.h').read_text().replace('naked,noinline)) LONG WINAPI fast_','naked,noinline,aligned(32))) LONG WINAPI fast_')
    put(ROOT/'interlocked_user_v48.h',header.encode())
    source=(ROOT/'domains_v47_r3.c').read_text().split('void WINAPI entry(void)')[0]
    source=source.replace('interlocked_user_v45.h','interlocked_user_v48.h').replace('naked,noinline)) LONG WINAPI lean_','naked,noinline,aligned(32))) LONG WINAPI lean_')
    extra=r'''
static DWORD T48[32768],records48;static volatile DWORD selected48 __attribute__((used));
static BOOL compare48(void){DWORD op,pair,len,order,b,v,n,at,checksum,starttick,endtick;LONG final;DWORD code[2];LARGE_INTEGER freq,begin,end;SYSTEM_INFO info;
 QueryPerformanceFrequency(&freq);T48[4]=freq.LowPart;T48[5]=freq.HighPart;GetSystemInfo(&info);T48[6]=info.dwProcessorType;
 if(!VirtualLock((void*)((DWORD)&global47&~4095U),4096))return FALSE;
 for(len=0;len<2;len++)for(op=0;op<3;op++)for(pair=0;pair<3;pair++)for(order=0;order<2;order++){
  n=len?1024:256;code[0]=api47(op,pair==2?2:1);code[1]=api47(op,pair==1?1:2);
  if(info.dwProcessorType!=PROCESSOR_INTEL_386)code[0]=code[1]=api47(op,0);
  for(b=0;b<16;b++){
   DWORD count;v=((b^(b>>1))&1)^order;selected48=code[v];global47=0;
   for(count=0;count<16;count++){if(op==2)((binary44)selected48)(&global47,7);else((unary44)selected48)(&global47);}
   global47=0;checksum=0;starttick=GetTickCount();QueryPerformanceCounter(&begin);
   for(count=0;count<n;count++){if(op==2)checksum+=((binary44)selected48)(&global47,7);else checksum+=((unary44)selected48)(&global47);}
   QueryPerformanceCounter(&end);endtick=GetTickCount();final=global47;
   at=128+records48*16;T48[at]=op;T48[at+1]=pair;T48[at+2]=len;T48[at+3]=order;T48[at+4]=b;T48[at+5]=v;T48[at+6]=n;T48[at+7]=(DWORD)(end.QuadPart-begin.QuadPart);T48[at+8]=(DWORD)((end.QuadPart-begin.QuadPart)>>32);T48[at+9]=final;T48[at+10]=checksum;T48[at+11]=starttick;T48[at+12]=endtick;T48[at+13]=selected48;T48[at+14]=code[0];T48[at+15]=code[1];records48++;S[10]=records48;
  }
 }VirtualUnlock((void*)((DWORD)&global47&~4095U),4096);return TRUE;
}
static BOOL save48(void){HANDLE f;DWORD n;f=CreateFileA("C:\\V48TIME.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(f==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(f,T48,sizeof(T48),&n,0)&&n==sizeof(T48)&&FlushFileBuffers(f);CloseHandle(f);return ok;}
void WINAPI entry(void){HANDLE map;HMODULE k;BOOL ok;
 map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x48000001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x48000002);
 k=GetModuleHandleA("KERNEL32.DLL");original_inc44=(unary44)GetProcAddress(k,"InterlockedIncrement");original_dec44=(unary44)GetProcAddress(k,"InterlockedDecrement");original_add44=(binary44)GetProcAddress(k,"InterlockedExchangeAdd");cas44=(cas_type44)GetProcAddress(k,"InterlockedCompareExchange");
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);T48[0]=0x4800da7a;S[1]=1200;ok=compare48();T48[1]=records48;T48[2]=ok;T48[3]=0x4800d00d;S[3]=ok?0:0x48000003;if(!save48())S[3]=0x48000004;S[11]=S[3];S[2]=S[3]?0x43b0bad0:0x43b0d00d;S[1]=1290;Sleep(5000);ExitProcess(S[3]?1:0);
}
'''
    extra=extra.replace('DWORD code[2];LARGE_INTEGER','DWORD code[2];BYTE*codebuf;DWORD copy;LARGE_INTEGER')
    extra=extra.replace(' QueryPerformanceFrequency(&freq);',' codebuf=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(!codebuf||!VirtualLock(codebuf,4096))return FALSE;\n QueryPerformanceFrequency(&freq);')
    extra=extra.replace('selected48=code[v];global47=0;', 'selected48=code[v];if(info.dwProcessorType==PROCESSOR_INTEL_386){for(copy=0;copy<128;copy++)codebuf[copy]=((BYTE*)code[v])[copy];if(!FlushInstructionCache(GetCurrentProcess(),codebuf,128))return FALSE;selected48=(DWORD)codebuf;}global47=0;')
    put(ROOT/'timing_v48_r2.c',(source+extra).encode())
    body=inspect.getsource(builder.main).replace('component-lab-r3','timing-lab-r2')
    for a,b in [("ROOT/'component_atomic_v44_r3.c'","ROOT/'timing_v48_r2.c'"),("OUT/'sources'","REF/'sources'"),("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'"),("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'"),("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_user_v48.h'"),("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)")]:body=body.replace(a,b)
    body=body.replace('trials=60','trials=576').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(builder.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<v48 aligned direct comparison>','exec'),scope);scope['main']()
    emit('timing-contract-r2.json',dict(source_sha256=sha(ROOT/'timing_v48_r2.c'),same_indirect_compiled_caller=True,same_executable_address=True,private_locked_code_page=True,copied_helper_extent=128,helper_alignment=32,
        pairs=['v45-v47','v45-v45','v47-v47'],orders=['ABBA','BAAB'],lengths=[256,1024],records=576,native_486_routes_retained=True,
        IRQ_tick_intervals_recorded=True,exclusive_handler_cost_claimed=False))
if __name__=='__main__':main()
