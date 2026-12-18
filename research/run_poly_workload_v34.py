"""Directed PolyText parameter/call/window relation and real Windows timings."""
from superopt_v34 import *
import run_workload_v34 as base
import profile_superopt_v34 as profile
from prepare_workload_v34 import put_guest
from inspect_installed_boot import FAT16
from verify_runtime_v17 import PresentCapture
import os,struct,statistics
RUNTIME=DEST/'workload-runtime';VM=RUNTIME/'vm';LAB=DEST/'workload-lab/r6';PLACEMENT=DEST/'polytext-placement'

def summary(data):
    r=base.summary(data);state=r.get('expanded_workload',{})
    if 'base' not in state:return r
    c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(r['kernel_base'],16);meta=json.loads((LAB/'workload.json').read_text());exports=meta['exports'];dll=state['base'];cr3=state['CR3']
    try:
        s=struct.unpack('<32I',c.read(dll+exports['Nt4PerfState'],128,cr3));state.update(poly_error=s[18],copies_locked=s[19],directed_cases_done=s[24])
        if state['marker']=='0x34e0d00d':
            n=c.val(dll+exports['Nt4PolyCount'],cr3);stride=c.val(dll+exports['Nt4PolyStride'],cr3);assert n==30 and stride==264
            r['poly_QPC_frequency']=struct.unpack('<Q',c.read(dll+exports['Nt4PolyFrequency'],8,cr3))[0];rows=[]
            for k in range(n):
                raw=c.read(dll+exports['Nt4PolyCases']+k*stride,stride,cr3);v=struct.unpack('<50I',raw[:200]);ticks=[]
                for b in range(4):ticks.append([v[25+6*b+2*j]+(v[26+6*b+2*j]<<32) for j in range(3)])
                rows.append(dict(marker=hex(v[0]),index=v[1],elements=v[2],length=v[3],font_id=v[4],requested_height=v[5],position=v[6],clipping=v[7],array_pointer=v[8],repetitions=v[9],API_calls=v[10],API_success=v[11],warm_calls=list(v[12:15]),timed_calls=list(v[15:18]),success=list(v[18:21]),pixel_hash=list(v[21:24]),pixels_equal=v[24],QPC_ticks=ticks,actual_height=v[49],actual_face=raw[200:264].decode('utf-16-le').split('\0')[0]))
            r['poly_cases']=rows
    except (ValueError,struct.error) as e:r['poly_capture_pending']=str(e)
    return r

def read_sources(cfg):
    rows=[]
    for file in cfg.parent.glob(cfg.name+'.*.jsonl'):
        last=None;count=0
        for line in file.read_text().splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('version')==35 and r.get('epoch')==r.get('end_epoch'):last=r;count+=1
        if last:rows.append(dict(file=str(file),sha256=core.sha(file.read_bytes()),publications=count,last_complete=last))
    return rows

def prepare():
    assert json.loads((PLACEMENT/'tests.json').read_text())['passed'] and json.loads((DEST/'poly-profiler/calibration.json').read_text())['passed']
    placement=json.loads((PLACEMENT/'placement.json').read_text());fs=FAT16(VM/'disk-cas-lab.img');original=fs.content('/WINNT/SYSTEM32/GDI32.DLL');fs.close();assert core.sha(original)==placement['source_sha256']
    put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/GDI32.DLL',(PLACEMENT/'GDI32.DLL').read_bytes());put_guest(VM/'disk-cas-lab.img','/WINNT/SYSTEM32/NT4PERF.DLL',(LAB/'NT4PERF.DLL').read_bytes())
    # Retarget the unchanged original GDI windows to the augmented test image.
    rows=json.loads((DEST/'expanded-profile-targets-r3.json').read_text());pe=pefile.PE(str(PLACEMENT/'GDI32.DLL'));gdibase=placement['preferred_base']
    for row in rows:
        if row['module']=='gdi32.dll':row.update(reference_source_sha256=row['source_sha256'],source_sha256=placement['output_sha256'],original_code_and_exports_kept=True)
    for variant in placement['variants']:
        rva=variant['window_rva'];rows.append(dict(module='gdi32.dll',rva=rva,pc=gdibase+rva,cr3=0,kind='poly-copy-'+variant['name'],expected=variant['pure_window'],expected_size=len(bytes.fromhex(variant['pure_window'])),source_sha256=placement['output_sha256'],kernel_global=False,base=gdibase,preferred_window_matches=True))
    cfg=profile.config(DEST/'poly-directed-targets.txt',rows);watch=[gdibase+0x16d32]+[gdibase+v['window_rva'] for v in placement['variants']]
    (DEST/'poly-directed-prepared.json').write_text(json.dumps(dict(config=str(cfg),config_sha256=core.sha(cfg.read_bytes()),watch_PCs=watch,placement=placement,DLL_metadata=str(LAB/'workload.json'),cases=30,original_API_path_not_patched=True,ISO_changed=False),indent=2)+'\n');return cfg,watch

def analyze(cfg,report):
    captured=json.loads(report.read_text());state=captured.get('expanded_workload',{});assert captured['bugcheck'][0]=='0x0' and state['marker']=='0x34e0d00d' and state['copies_locked']==1,captured.get('expanded_workload')
    sources=read_sources(cfg);assert sources and all(s['last_complete']['poly_overflow']==0 for s in sources);targets=json.loads(cfg.with_suffix('.json').read_text());placement=json.loads((PLACEMENT/'placement.json').read_text());by_pc={r['pc']:n for n,r in enumerate(targets)}
    ids=[by_pc[placement['preferred_base']+0x16d32]]+[by_pc[placement['preferred_base']+v['window_rva']] for v in placement['variants']];groups=collections.Counter()
    for s in sources:
        for target,cr3,esi,edi,hits in s['last_complete']['poly_groups']:groups[target,cr3,esi,edi]+=hits
    rows=[];frequency=captured['poly_QPC_frequency'];cr3=state['CR3'];assert frequency>0
    for case in captured['poly_cases']:
        assert case['marker']=='0x34f0d00d' and case['pixels_equal']==1
        expected=[case['API_calls']]+[case['warm_calls'][v]+case['timed_calls'][v] for v in range(3)]
        actual=[groups[ident,cr3,case['array_pointer'],case['elements']] for ident in ids]
        assert actual==([0]*4 if case['elements']==0 else expected),(case['index'],actual,expected)
        assert case['API_success'] in [0,case['API_calls']] and len(set(case['success']))==1
        assert case['success'][0] in [0,expected[1]] and bool(case['success'][0])==bool(case['API_success'])
        ticks=[[case['QPC_ticks'][b][v] for b in range(4)] for v in range(3)];med=[statistics.median(x) for x in ticks]
        rows.append(dict(**case,actual_window_counts=actual,expected_function_invocations=expected,window_per_API_call=0 if not case['elements'] else actual[0]/case['API_calls'],
            QPC_median_ticks=med,observed_microseconds_per_call=[x*1e6/(frequency*case['repetitions']) for x in med],
            relative_observed_savings_percent=[0]+[(med[0]-med[v])*100/med[0] if med[0] else 0 for v in [1,2]],
            timing_intervals_overlap=[True]+[not(max(ticks[v])<min(ticks[0]) or min(ticks[v])>max(ticks[0])) for v in [1,2]],
            production_gain_claim=False))
    result=dict(passed=True,CPU='am386-dx40',engine='Private 86Box v7 interpreter with per-hit byte/CR3/ESI/EDI counters',QPC_frequency=frequency,rows=rows,source=sources,raw_report=str(report),
        all_API_to_window_relations_checked=True,no_original_code_or_exports_replaced=True,code_pages_locked_and_RX_checked=True,pixel_and_return_outcomes_equal=True,
        matrix='30 bounded parameter cases: six counts x five lengths, with three font families/heights/position/clipping settings; not an exhaustive factorial',
        low_level_PIT_five_CPU_measurements_separate=True,Windows_other_CPU_profiles_not_yet_tested=True,not_a_hardware_or_systemwide_speedup=True,
        bytes_reclaimed=0,trampolines_removed=0,experimental_module_growth_bytes=placement['new_section_growth_bytes'],ISO_unchanged=True)
    (DEST/'poly-directed-results.json').write_text(json.dumps(result,indent=2)+'\n');print('Directed PolyText Windows comparison PASS',len(rows),'cases, exact API/window counts and equal pixels',flush=True)

def main():
    cfg,watch=prepare();os.environ['NT4_ACTIVE_WORKLOAD_META']=str(LAB/'workload.json');os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_POLY_PROFILE_PCS']=','.join(format(x,'x') for x in watch)
    profile.RUNTIME=RUNTIME;launch=profile.setup(VM,DEST/'poly-profiler/86Box.exe');sys.argv=[sys.argv[0],'v34-poly-directed-386-run1','900']
    launch(vm_dir=VM,summary_fn=summary,first_capture_seconds=60,post_logon_seconds=900,stop_when=lambda r:r.get('expanded_workload',{}).get('marker') in ['0x34e0d00d','0x34e0bad0'],cpu_label='am386-dx40-directed-PolyText')
    analyze(cfg,RUNTIME/'reports/v34-poly-directed-386-run1/result.json')
if __name__=='__main__':main()
