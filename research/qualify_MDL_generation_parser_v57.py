"""Synthetic ownership-join oracle, never presented as an NT4 execution."""
from v57_common import *
from analyze_MDL_generation_v57 import correlate_trace


def main():
    plan=read(OUT/'MDL-generation-predeclared.json');targets={t['label']:t for t in plan['targets']};X=0xa0000000;Y=X+4096;Z=X+8192
    A=[0x80500000,0x80400000,4,20,123,456,789,10,1];B=[0x80510000,0x80400000,4,21,123,456,790,10,1]
    def event(label,identity,tsc,sp,ret,pointer=0,va=0x400000,length=8192):
        t=targets[label];before=[0]*8;before[4]=sp;after=list(before);args=[ret,0,0,0];memory=[[1,0]for _ in range(16)]
        if label=='allocate-entry':args=[ret,va,length,0];after[4]=sp-4
        elif label=='allocate-return':
            before[0]=before[1]=pointer;after=list(before);after[4]=sp+24;args=[ret,va,length,0]
            pages=((va&4095)+length+4095)//4096;values=[0,(8<<16)|(28+4*pages),0,0,va&~4095,length,va&4095];memory=[[1,value]for value in values]+[[1,0]for _ in range(9)]
        elif label=='free-entry':args=[ret,pointer,0,0];after[4]=sp-4
        elif label=='free-return':args=[ret,pointer,0,0];after[4]=sp+8
        return dict(type='event',synthetic_fixture=True,id=t['id'],pc=t['PC'],identity=identity,tsc=tsc,fault=0,before=before,after_regs=after,args=args,memory=memory)
    scenarios={
        'reuse-before-old-free-return':[
            event('allocate-entry',A,10,0x1000,0xf0),event('allocate-return',A,20,0x1000,0xf0,X),
            event('free-entry',A,30,0x2000,0xf1,X),event('allocate-entry',B,40,0x3000,0xf2,va=0x402000,length=4096),event('allocate-return',B,50,0x3000,0xf2,X,va=0x402000,length=4096),
            event('free-return',A,60,0x2000,0xf1,X),event('free-entry',B,70,0x4000,0xf3,X),event('free-return',B,80,0x4000,0xf3,X),
            event('free-entry',A,90,0x5000,0xf4,X),event('free-return',A,100,0x5000,0xf4,X)],
        'overlap-without-new-observed-allocation':[
            event('allocate-entry',A,10,0x1000,0xf0),event('allocate-return',A,20,0x1000,0xf0,X),event('free-entry',A,30,0x2000,0xf1,X),
            event('free-entry',B,40,0x3000,0xf2,X),event('free-return',B,50,0x3000,0xf2,X),event('free-return',A,60,0x2000,0xf1,X)],
        'censoring-and-invalid-identity':[
            event('free-entry',A,10,0x1000,0xf0,Y),event('free-return',A,20,0x1000,0xf0,Y),event('allocate-entry',B,30,0x2000,0xf1),
            event('free-entry',B,40,0x3000,0xf2,Z),event('allocate-return',A,50,0x4000,0xf9,Z),event('allocate-entry',A[:-1]+[0],60,0x5000,0xfa)]}
    rows=[]
    for name,events in scenarios.items():
        path=OUT/'MDL/generation-parser-fixtures'/(name+'.jsonl');content=[dict(type='block_start',id=46,synthetic_fixture=True)]+events+[dict(type='block',id=46,synthetic_fixture=True)]
        put(path,(''.join(json.dumps(e)+'\n'for e in content)).encode());r=correlate_trace(plan,path);checks=dict(no_header_failures=not r['header_failures'],no_false_event_cap=not r['event_cap_reached_or_ambiguous'])
        if name.startswith('reuse-'):
            g=r['generations'];f=r['free_completed_frames'];checks.update(two_generations=len(g)==2,old_free_closes_old_only=g[0]['free_entry_tsc']==30 and g[0]['free_return_tsc']==60,
                new_generation_retained=g[1]['free_entry_tsc']==70 and g[1]['free_return_tsc']==80,
                new_generation_reuse_class=g[1]['reuse_class']=='reuse_after_free_entry_before_its_observed_return',
                completed_old_not_reused_for_unknown_free=[x['generation_id']for x in f]==[0,1,None],unknown_free_censored=any(x['kind']=='free_left_censored_or_external_allocation'for x in r['unmatched_or_left_censored']))
        elif name.startswith('overlap-'):
            g=r['generations'];checks.update(one_generation=len(g)==1,original_interval_not_overwritten=g[0]['free_entry_tsc']==30 and g[0]['free_return_tsc']==60,
                overlap_marked_unknown=any(x['kind']=='free_overlap_without_observed_new_allocation'for x in r['unmatched_or_left_censored']),
                overlapping_completion_not_misattributed=[x['generation_id']for x in r['free_completed_frames']]==[None,0])
        else:checks.update(right_alloc=len(r['right_censored_allocations'])==1,right_free=len(r['right_censored_frees'])==1,no_fabricated_generation=r['allocation_generations']==0,
            invalid_identity=r['bad_identity_events']==1,unpaired_return=any(x['kind']=='allocate_return_without_entry'for x in r['unmatched_or_left_censored']))
        rows.append(dict(scenario=name,checks=checks,passed=all(checks.values()),synthetic_trace_sha256=sha(path),correlation=r))
    emit('MDL/generation-parser-qualification.json',dict(time_UTC=utcnow(),passed=all(row['passed']for row in rows),scenarios=rows,
        analyzer_sha256=sha(ROOT/'analyze_MDL_generation_v57.py'),qualification_source_sha256=sha(Path(__file__)),
        synthetic_handwritten_event_order_and_expected_generation_ids_not_guest_measurements=True,
        actual_NT4_CPU_VM_MDL_lifetime_or_provider_test=False,actual_MDL_workload_not_run_or_replayed=True,
        original_guest_EXE_and_functional_acceptance_criteria_unchanged=True))
    print('Synthetic MDL correlation parser',all(row['passed']for row in rows),[(row['scenario'],[k for k,v in row['checks'].items()if not v])for row in rows],flush=True)


if __name__=='__main__':main()
