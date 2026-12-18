from v49_common import *
import inspect
import build_component_v44_r3 as builder
def main():
    s=(ROOT/'timing_v48_r2.c').read_text().replace('T48[32768]','T48[131072]')
    s=s.replace('DWORD op,pair,len,order,b,v,n,at,checksum,starttick,endtick;', 'DWORD op,pair,len,order,b,v,n,at,checksum,starttick,endtick,epoch,setting,condition,priority,times,tid,gtok;FILETIME ct,et,k0,u0,k1,u1;ULARGE_INTEGER kbefore,ubefore,kafter,uafter;')
    s=s.replace('for(len=0;len<2;len++)for(op=0;', 'tid=GetCurrentThreadId();S[20]=0x49aab001;S[23]=tid;\n for(epoch=0;epoch<2;epoch++){if(epoch)Sleep(3000);for(setting=0;setting<4;setting++){condition=epoch?3-setting:setting;priority=condition>>1;times=condition&1;if(!SetPriorityClass(GetCurrentProcess(),priority?HIGH_PRIORITY_CLASS:NORMAL_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_NORMAL))return FALSE;\n for(len=0;len<3;len++)for(op=0;')
    s=s.replace('n=len?1024:256;', 'n=len==0?64:len==1?256:1024;').replace('for(b=0;b<16;b++)','for(b=0;b<8;b++)')
    s=s.replace('checksum=0;starttick=', 'checksum=0;gtok=times?GetThreadTimes(GetCurrentThread(),&ct,&et,&k0,&u0):1;S[21]=records48+1;S[22]=1;starttick=')
    s=s.replace('endtick=GetTickCount();final=', 'endtick=GetTickCount();S[22]=0;if(times){gtok=gtok&&GetThreadTimes(GetCurrentThread(),&ct,&et,&k1,&u1);kbefore.LowPart=k0.dwLowDateTime;kbefore.HighPart=k0.dwHighDateTime;ubefore.LowPart=u0.dwLowDateTime;ubefore.HighPart=u0.dwHighDateTime;kafter.LowPart=k1.dwLowDateTime;kafter.HighPart=k1.dwHighDateTime;uafter.LowPart=u1.dwLowDateTime;uafter.HighPart=u1.dwHighDateTime;kafter.QuadPart=kafter.QuadPart+uafter.QuadPart-kbefore.QuadPart-ubefore.QuadPart;}final=')
    s=s.replace('at=128+records48*16;', 'at=128+records48*24;')
    s=s.replace('T48[at+15]=code[1];records48++;','T48[at+15]=code[1];T48[at+16]=priority;T48[at+17]=times;T48[at+18]=epoch;T48[at+19]=GetPriorityClass(GetCurrentProcess());T48[at+20]=gtok;T48[at+21]=times?kafter.LowPart:0xffffffff;T48[at+22]=times?kafter.HighPart:0xffffffff;T48[at+23]=tid;records48++;')
    end=s.rfind(' }VirtualUnlock(');assert end>=0;s=s[:end]+s[end:].replace(' }VirtualUnlock(', ' }}}VirtualUnlock(',1)
    s=s.replace('V48TIME.BIN','V49TIME.BIN').replace('0x4800','0x4900')
    put(ROOT/'timing_v49_r2.c',s.encode())
    body=inspect.getsource(builder.main).replace('component-lab-r3','timing-lab-r2')
    for a,b in [("ROOT/'component_atomic_v44_r3.c'","ROOT/'timing_v49_r2.c'"),("OUT/'sources'","REF/'sources'"),("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'"),("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'"),("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_user_v48.h'"),("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)")]:body=body.replace(a,b)
    body=body.replace('trials=60','trials=3456').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(builder.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<v49 factorial timing>','exec'),scope);scope['main']()
    put(OUT/'timing-lab-r2/U40LOAD.EXE',(OUT/'timing-lab-r2/U43LAB.EXE').read_bytes())
    emit('timing-contract.json',dict(source_sha256=sha(ROOT/'timing_v49_r2.c'),records=3456,record_DWORDs=24,lengths=[64,256,1024],priorities=['normal','high'],GetThreadTimes=[False,True],epochs=['early','after_3_seconds_Sleep'],setting_order_balanced_between_epochs=True,whole_system_prior_state_equivalent=False,
        same_address_and_compiled_caller=True,ABBA_BAAB=True,all_outliers_retained=True,hardware_independence_assumed=False,phase_markers_bracket_QPC_and_tick_reads=True))
    print('v49 factorial timing harness built',flush=True)
if __name__=='__main__':main()
