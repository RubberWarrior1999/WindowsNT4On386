from v48_common import *
import inspect
import build_component_v44_r3 as builder

def main():
    source=(ROOT/'timing_v48_r2.c').read_text()
    source=source.replace('LARGE_INTEGER freq,begin,end;', 'FILETIME ct,et,k0,u0,k1,u1;ULARGE_INTEGER kd,ud,kt,ut;DWORD timesok;LARGE_INTEGER freq,begin,end;')
    source=source.replace(' QueryPerformanceFrequency(&freq);', ' if(!SetPriorityClass(GetCurrentProcess(),HIGH_PRIORITY_CLASS)||!SetThreadPriority(GetCurrentThread(),THREAD_PRIORITY_HIGHEST))return FALSE;T48[7]=GetPriorityClass(GetCurrentProcess());T48[8]=GetThreadPriority(GetCurrentThread());\n QueryPerformanceFrequency(&freq);')
    source=source.replace('checksum=0;starttick=', 'checksum=0;timesok=GetThreadTimes(GetCurrentThread(),&ct,&et,&k0,&u0);starttick=')
    source=source.replace('endtick=GetTickCount();final=', 'endtick=GetTickCount();timesok=timesok&&GetThreadTimes(GetCurrentThread(),&ct,&et,&k1,&u1);kd.LowPart=k1.dwLowDateTime;kd.HighPart=k1.dwHighDateTime;kt.LowPart=k0.dwLowDateTime;kt.HighPart=k0.dwHighDateTime;ud.LowPart=u1.dwLowDateTime;ud.HighPart=u1.dwHighDateTime;ut.LowPart=u0.dwLowDateTime;ut.HighPart=u0.dwHighDateTime;kd.QuadPart-=kt.QuadPart;ud.QuadPart-=ut.QuadPart;T48[12000+records48*8]=timesok;T48[12001+records48*8]=kd.LowPart;T48[12002+records48*8]=kd.HighPart;T48[12003+records48*8]=ud.LowPart;T48[12004+records48*8]=ud.HighPart;final=')
    put(ROOT/'timing_v48_r3.c',source.encode())
    body=inspect.getsource(builder.main).replace('component-lab-r3','timing-lab-r3')
    for a,b in [("ROOT/'component_atomic_v44_r3.c'","ROOT/'timing_v48_r3.c'"),("OUT/'sources'","REF/'sources'"),("ROOT/'interlocked_user_v44_r3.h'","ROOT/'interlocked_user_v48.h'"),("(ROOT/'superopt-v43/workload-lab-r5'/name)","(REF/'component-lab-r3'/name)")]:body=body.replace(a,b)
    body=body.replace("OUT/'sources/csrsrv.dll'","REF/'sources/csrsrv.dll'").replace("OUT/'sources/kernel32.dll'","REF/'sources/kernel32.dll'")
    body=body.replace('trials=60','trials=576').replace('source_windows=[0x2179,0x21c6,0x21da]','source_windows=[]')
    scope=dict(builder.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(body,'<v48 priority experiment>','exec'),scope);scope['main']()
    put(OUT/'timing-lab-r3/U40LOAD.EXE',(OUT/'timing-lab-r3/U43LAB.EXE').read_bytes())
    code=(ROOT/'run_timing_v48.py').read_text().replace('timing-lab-r2','timing-lab-r3').replace('performance-v48-','performance-v48priority-').replace('timing-result-','priority-result-').replace('timing-{cpu}','priority-{cpu}')
    put(ROOT/'run_timing_v48_r3.py',code.encode())
    emit('timing-contract-r3.json',dict(source_sha256=sha(ROOT/'timing_v48_r3.c'),parent='timing-contract-r2.json',priority_class=128,thread_priority=2,thread_times_logged=True,wall_time_not_exclusive_CPU_time=True,all_outliers_retained=True,guest_priority_changed_in_private_copy_only=True))
if __name__=='__main__':main()
