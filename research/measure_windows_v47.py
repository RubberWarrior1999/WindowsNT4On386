"""PIT measurements of exact full register windows across three seed contexts."""
from v47_common import *
import measure_native_v43 as previous,inspect,contextlib
from calibrate_observer_v44 import setup

def main():
    plan=read(OUT/'multiply-whole-window-plan.json');cases=[('A-A-control','89d83bc1','89d83bc1',[])]
    for r in plan['cases']:cases.append((r['module']+'-'+hex(r['window_rva']),r['old'],r['new'],[]))
    # Keep a larger candidate as a real time/size tradeoff, rather than pruning
    # it merely because it cannot recover bytes.
    catalog=read(V45/'multiply-catalog.json')
    g=next(r for r in catalog['rows']if r['module']=='gdi32.dll'and r.get('window_rva')==0x16d32)
    larger=min((a for a in g['alternatives']if a['bytes_saved']<0),key=lambda a:len(a['new']))
    cases.append(('GDI-known-window-larger-tradeoff',g['old'],larger['new'],[]))
    assert len(cases)<=7, 'ROM results must not overlap loop scratch storage'
    emit('whole-window-PIT-plan.json',dict(cases=cases,seed_contexts=['mixed','zero','seven'],five_profiles=True,
        original_ROM_builder_unchanged=True,not_API_timing=True,GDI_known_controls_not_new_discoveries=True))
    for label,value in [('mixed',None),('zero',0),('seven',7)]:
        source=inspect.getsource(previous.main);start=source.index('    prefix=');end=source.index('    rows=',start)
        source=source[:start]+'    prefix=b""\n    cases='+repr(cases)+'\n'+source[end:]
        source=source.replace("read(OUT/'calibration-results.json')","read(REF/'calibration-results-r2.json')")
        source=source.replace("'native-ring0'",repr('whole-window-'+label+'-ROM')).replace("'native-measurements'",repr('whole-window-'+label)).replace("'native-PIT-results.json'",repr('whole-window-'+label+'-PIT.json')).replace("b'30000 0 0 be\\n'","b'10000 0 0 b8\\n'")
        if value is not None:
            replacements=[('mov eax,0x12345678;mov ebx,0x87654321;mov ecx,0x23456789;mov edx,0xfedcba98;',f'mov eax,{value};mov ebx,{value};mov ecx,{value};mov edx,{value};'),
                ('mov esi,0x3456789a;mov edi,0x76543210;mov ebp,0x456789ab;',f'mov esi,{value};mov edi,{value};mov ebp,{value};')]
            expr='inspect.getsource(reference.build)'
            for old,new in replacements:expr+='.replace('+repr(old)+','+repr(new)+')'
            source=source.replace('inspect.getsource(reference.build)',expr)
        scope=dict(previous.__dict__,OUT=OUT,ROOT=ROOT,REF=REF,setup=setup,emit=emit,put=put,read=read)
        with (OUT/f'whole-window-{label}-console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            exec(compile(source,'<v47 full-window seeds PIT>','exec'),scope);scope['main']()
        print('PIT context',label,'completed on five profiles',flush=True)

if __name__=='__main__':main()
