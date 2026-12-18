from v57_common import *

def main():
    outputs=[]
    for kind in ['nonflat','twin']:
        f=OUT/'context-domain-calibration'/kind/'r1';r=read(f/'reports/rom/result.json');probe=read(f/'contexts.json');cpu=r['effective_cpu_model'];checks={}
        checks['CPU']=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_debug_regs_486')==0 and cpu.get('cpu_use_dynarec')==0
        checks['new_format']=probe['format']=='NT4-v57-domain-context-1';checks['observer_hash']=cpu.get('exe_sha256')==read(OUT/'context-domain-observer-build.json')['exe_sha256']
        checks['reset']=r['reset_EDX']=='0x308';checks['no_mismatch_overflow']=probe['byte_mismatch']==probe['overflow']==0
        checks['hit_conservation']=sum(b['hits']for b in probe['buckets'])==probe['hits'];checks['one_bucket']=len(probe['buckets'])==1
        b=probe['buckets'][0]if probe['buckets']else dict(segments_and_TR=[0]*28,first_example=[0]*24,properties=0,return_PC=0)
        if kind=='nonflat':
            plan=read(OUT/'context-domain-calibration/nonflat/predeclared.json');checks['complete']=r['marker']=='0x57c1d00d'and r['records_completed']==1
            checks['hits']=probe['hits']==1;checks['target']=probe['target_PC']==0x14000
            checks['distinct_selectors']=[b['segments_and_TR'][i]for i in [0,7,14]]==plan['expected_selectors']
            checks['distinct_cached_bases']=[b['segments_and_TR'][i]for i in [1,8,15]]==plan['expected_bases']
            checks['distinct_cached_limits']=[b['segments_and_TR'][i]for i in [2,9,16]]==plan['expected_limits']
            checks['arguments']=b['first_example'][4:9]==plan['expected_args'];checks['source_context']=b['first_example'][9:18]==plan['expected_context']
            checks['properties']=b['properties']==4031+24576
            checks['cached_TR']=b['segments_and_TR'][21:24]==[48,0x72000,0x67]
            data=(f/'reports/rom/guest-ram.bin').read_bytes();desc=data[0x1e030:0x1e038]
            checks['GDT_differs_from_cache']=int.from_bytes(desc[:2],'little')==0x7f and int.from_bytes(desc[2:4],'little')==0x3000 and desc[4]==7
            detail=dict(properties=b['properties'],segments=b['segments_and_TR'],first_example=b['first_example'])
        else:
            original=OUT/'context-zero23-PIT/qualification/r1';old=read(original/'reports/rom/result.json')
            checks['complete']=r['marker']=='0x57f1d00d'and r['records_completed']==2;checks['hits']=probe['hits']==32;checks['target']=probe['target_PC']==0x801f2c40
            checks['properties']=b['properties']==8183+24576;checks['flat_selectors']=[b['segments_and_TR'][i]for i in [0,7,14]]==[16]*3
            checks['flat_cached_bases']=[b['segments_and_TR'][i]for i in [1,8,15]]==[0]*3;checks['flat_cached_limits']=[b['segments_and_TR'][i]for i in [2,9,16]]==[0xffffffff]*3
            checks['architectural_rows']=len(r['rows'])==len(old['rows'])==2 and all([v for k,v in enumerate(a)if k not in [0,8,9]]==[v for k,v in enumerate(c)if k not in [0,8,9]]for a,c in zip(r['rows'],old['rows']))
            events=[json.loads(x)for x in(f/'boundaries.jsonl').read_text().splitlines()];before=[json.loads(x)for x in(original/'boundaries.jsonl').read_text().splitlines()]
            newer=[events[i+1]['tsc']-events[i]['tsc']for i in range(0,len(events),2)];older=[before[i+1]['tsc']-before[i]['tsc']for i in range(0,len(before),2)]
            checks['same_emulated_boundary_cycles']=len(newer)==len(older)==2 and newer==older
            detail=dict(properties=b['properties'],segments=b['segments_and_TR'],first_example=b['first_example'],old_model_deltas=older,new_model_deltas=newer,
                old_reference_result_sha256=sha(original/'reports/rom/result.json'),old_reference_not_rerun=True,
                PIT_tick_differences=[a[0]-c[0]for a,c in zip(r['rows'],old['rows'])],
                old_RAM_sha256=sha(original/'reports/rom/guest-ram.bin'),new_RAM_sha256=sha(f/'reports/rom/guest-ram.bin'))
        passed=all(checks.values());outputs.append(dict(kind=kind,passed=passed,checks=checks,detail=detail,CPU=cpu,
            source_result_sha256=sha(f/'reports/rom/result.json'),probe_sha256=sha(f/'contexts.json')))
        print('New context observer calibration',kind,passed,checks,flush=True)
    emit('context-domain-calibration/qualification.json',dict(time_UTC=utcnow(),passed=all(x['passed']for x in outputs),jobs=outputs,
        observed_current_cache_fields_not_GDT_inference=True,zero_emulated_cycle_effect_in_scoped_identical_ROM_twin=outputs[1]['checks']['same_emulated_boundary_cycles'],
        Windows_host_wall_time_overhead_not_measured=True,no_universal_CPU_or_RF_or_Windows_architecture_certificate=True,
        original_384sample_campaign_not_replayed=True,Windows_use_allowed_only_if_passed=True))

if __name__=='__main__':main()
