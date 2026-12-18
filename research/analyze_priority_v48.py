from v48_common import *
import analyze_timing_v48 as baseline,inspect,statistics as st

def main():
    code=inspect.getsource(baseline.one).replace('timing-result-','priority-result-').replace('timing-lab-r2','timing-lab-r3')
    scope=dict(baseline.__dict__);exec(code,scope);rows=[scope['one']('am386-dx40',str(n))for n in [3,4]]
    for r in rows:
        m=read(OUT/f"priority-result-am386-dx40-{r['rep']}.json");j=struct.unpack('<32768I',(Path(m['folder'])/'V48TIME.BIN').read_bytes())
        assert j[7:9]==(128,2)
        for i,x in enumerate(r['records']):
            a=j[12000+i*8:12008+i*8];assert a[0]==1
            x['kernel_100ns']=a[1]+(a[2]<<32);x['user_100ns']=a[3]+(a[4]<<32)
    control=[]
    for n in [256,1024]:
        v=[abs(x)for r in rows for s in r['summaries']if s['pair']!='v45-v47'and s['length']==n for x in s['four_group_differences']]
        control.append(dict(length=n,max_abs_group_cycles=max(v),median_abs_group_cycles=st.median(v)))
    emit('priority-timing-analysis.json',dict(rows=rows,controls=control,baseline_controls=read(OUT/'direct-timing-analysis.json')['controls'],
        all_outliers_retained=True,priority_plus_thread_time_instrumentation_changed=True,causal_effect_of_priority_alone_proved=False,
        GetThreadTimes_quantized_not_cycle_precision=True,IRQ_cost_still_in_wall_PIT=True,model_cycles_not_physical_Am386_cycles=True))
    print('Priority controls:',control)
    print('1024 direct gains:',[[(s['op'],s['order'],round(s['cycles_saved'],3))for s in r['summaries']if s['pair']=='v45-v47'and s['length']==1024]for r in rows])
if __name__=='__main__':main()
