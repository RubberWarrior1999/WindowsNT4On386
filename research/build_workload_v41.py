from v41_common import *
import build_isolated_loader_v40 as old,inspect

def main():
    lab=OUT/os.environ.get('V41_BUILD_LAB','workload-lab-r3');assert not (lab/'NT4PERF.DLL').exists()
    parent=old.PARENT
    parent=parent.replace('DWORD n,i,exitcode','DWORD n,i,job,exitcode')
    start=' n=GetSystemDirectoryA(path,MAX_PATH);'
    parent=parent.replace(start,' for(job=0;job<16;job++){shared[8]=((job%4)==1||(job%4)==2);shared[9]=(job/4)%2;shared[10]=job;\n'+start)
    stop=' for(i=0;i<2048;i++)Nt4Load40[i]=shared[i];'
    parent=parent.replace(stop,' if(!launched||wait!=WAIT_OBJECT_0||exitcode!=0)break;shared[1]=job+1;\n }\n'+stop)
    source=inspect.getsource(old.main).replace("(ROOT/'loader_probe_v40.h')","(ROOT/'loader_probe_v41.h')")
    duration=int(os.environ.get('V41_STRESS_MS','0'))
    if duration:
        assert 60000<=duration<=3600000
        parent+='\nstatic void stress41(void){DWORD started=GetTickCount();Nt4Load40[51]=started;do{if(!user36()){Nt4Load40[53]++;break;}Nt4Load40[50]++;Sleep(50);}while(GetTickCount()-started<'+str(duration)+');Nt4Load40[52]=GetTickCount()-started;}\n'
        source=source.replace("    put(LAB/'workload40.c'","    parent=parent.replace('Nt4Load40[43]=user36();','Nt4Load40[43]=user36();stress41();')\n    put(LAB/'workload40.c'")
    scope=dict(old.__dict__,OUT=OUT,LAB=lab,PARENT=parent)
    exec(compile(source,'<v41 isolated ABBA COW/exception child>','exec'),scope);scope['main']()
    emit(lab.name+'-contract.json',dict(samples=16,order='ABBA ABBA ABBA ABBA; normal/forced base alternates by group',fresh_process_per_sample=True,same_preferred_base=0x62000000,concurrent_threads_per_sample=4,functional_calls_per_sample=512,COW='two SEC_IMAGE views from same file plus loaded image; private write must not alter other views; raw and specialized loaded bytes may differ',exceptions=['read PAGE_NOACCESS','write PAGE_READONLY','PAGE_GUARD first read, second read succeeds'],callback_table_before_load_after_load_after_unload=True,never_inject_lifecycle_unload_into_Winlogon=True,stress_requested_guest_ms=duration,stress_passed=False,prolonged_stability=False))
if __name__=='__main__':main()
