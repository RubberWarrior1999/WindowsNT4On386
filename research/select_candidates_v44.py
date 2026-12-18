"""Binary integer decisions must honor unresolved contracts and frequencies."""
from v44_common import *
import z3 as z

def main():
    output=[]
    for cpu in read(OUT/'component-analysis.json')['rows']:
        if cpu['folder'].endswith('-B3'):continue
        solver=z.Optimize();items=[];variables=[];scores=[]
        for row in cpu['measurements']:
            x=z.Int('interlocked_'+str(row['op']));solver.add(x>=0,x<=1)
            eligible=cpu['full_debug_and_exception_contract_certified']
            if not eligible:solver.add(x==0)
            site=[0x511a,0x512e,0x5169][row['op']];frequency=sum(f['UD']for f in cpu['frequencies']if f['rva']==site and f['phase']in[0,1]);contract='observed #UD requests in untagged/startup phases of component run'
            if cpu['actual_CPU']['family']=='am386dx':
                frequency=read(OUT/'normal-session-analysis.json')['rows'][1]['KERNEL32_UD'][hex(site)];contract='observed #UD requests during separately recorded real logon plus bounded desktop/GDI/NTFS/NTVDM workload; no directed atomic microbenchmark'
            scores.append(x*z.RealVal(str(row['cycles_saved']))*frequency)
            variables.append(x);items.append(dict(kind='Interlocked component prototype',op=row['op'],cycles_saved=row['cycles_saved'],eligible=eligible,frequency_weight=frequency,frequency_contract=contract,estimated_score_not_a_measured_Windows_gain=True,reason='normal resident-RW prototype only; API exception/stack/debug contracts open'))
        for n,row in enumerate(read(OUT/'affine-PIT-results.json')['rows']):
            if row['CPU']!=cpu['actual_CPU'].get('profile_name',cpu['folder'].split('-performance-')[0]):continue
            x=z.Int('affine_'+str(n));solver.add(x>=0,x<=1,x==0);variables.append(x);items.append(dict(kind='arithmetic window',case=row['case'],cycles_saved=row['cycles_saved'],eligible=False,frequency_weight=None,reason='references and code observers not closed; runtime frequency not measured'))
        solver.maximize(z.Sum(scores));assert solver.check()==z.sat;model=solver.model();assert all(model[x].as_long()==0 for x in variables)
        output.append(dict(CPU=cpu['folder'].split('-performance-')[0],candidates=items,selected=0,certified_reused_bytes=0,frequency_weights_not_invented=True))
    emit('integer-selection-r2.json',dict(rows=output,integer_binary_decisions=True,no_new_production_payload_selected=True,existing_selector_backend_unchanged=True,zero_selection_is_a_contract_result_not_a_zero_speedup_measurement=True))

if __name__=='__main__':main()
