"""Trace matching by thread birth, frame and return, with explicit censoring."""
from v57_common import *
from collections import Counter,defaultdict


def correlate_trace(plan,trace):
    targets={r['id']:r for r in plan['targets']};entries=[];allocs=defaultdict(list);frees=defaultdict(list);generations=[];active={};latest={};unmatched=[];provider_rows=[];counts=Counter();phase=0;events=0;bad_identity=0;faults=[];header_failures=[]
    def key(event):
        nonlocal bad_identity
        identity=tuple(event['identity'])
        if not identity[-1]or not identity[0]:bad_identity+=1;return None
        return identity
    def find(frames,identity,esp,ret,kind,event):
        candidates=frames[identity]
        index=next((n for n in range(len(candidates)-1,-1,-1)if candidates[n]['entry_ESP']==esp and candidates[n]['return_PC']==ret),None)
        if index is None:unmatched.append(dict(kind=kind,phase=phase,tsc=event['tsc'],identity=list(identity),ESP=esp,return_PC=ret));return None
        return candidates.pop(index)
    for line in trace.read_text().splitlines():
        e=json.loads(line)
        if e['type']=='block_start':phase=e['id'];continue
        if e['type']=='block':phase=0;continue
        if e['type']!='event':continue
        events+=1;t=targets[e['id']];assert e['pc']==t['PC'];label=t['label'];counts[(phase,label)]+=1
        identity=key(e)
        if e['fault']:faults.append(dict(label=label,tsc=e['tsc'],phase=phase));continue
        if identity is None:continue
        before=e['before'];after=e['after_regs'];args=e['args'];esp=before[4]
        if label=='allocate-entry':
            frame=dict(entry_tsc=e['tsc'],phase=phase,identity=list(identity),entry_ESP=esp,return_PC=args[0],VA=args[1],length=args[2],secondary=args[3]&255,providers=[],pop_observations=[])
            allocs[identity].append(frame);entries.append(frame);continue
        if label=='free-entry':
            pointer=args[1];gid=active.get(pointer)
            if gid is not None and generations[gid]['state']=='FREE_IN_PROGRESS':
                unmatched.append(dict(kind='free_overlap_without_observed_new_allocation',pointer=pointer,tsc=e['tsc'],phase=phase));gid=None
            frame=dict(entry_tsc=e['tsc'],phase=phase,identity=list(identity),entry_ESP=esp,return_PC=args[0],pointer=pointer,generation_id=gid,providers=[])
            frees[identity].append(frame)
            if gid is not None:generations[gid]['free_entry_tsc']=e['tsc'];generations[gid]['state']='FREE_IN_PROGRESS'
            else:unmatched.append(dict(kind='free_left_censored_or_external_allocation',pointer=pointer,tsc=e['tsc'],phase=phase))
            continue
        if label=='allocate-return':
            frame=find(allocs,identity,esp,args[0],'allocate_return_without_entry',e)
            if frame is None:continue
            frame.update(return_tsc=e['tsc'],pointer=before[0],return_ESP_checked=after[4]==((esp+24)&0xffffffff))
            if not frame['return_ESP_checked']:unmatched.append(dict(kind='allocate_return_ESP_mismatch',tsc=e['tsc']))
            if not before[0]:frame['allocation_failed_NULL']=True;continue
            words=e['memory'];readable=all(v[0]for v in words[:7]);header=None
            if readable:
                raw=b''.join(struct.pack('<I',v[1])for v in words[:7]);nxt,size,flags,unused0,unused1,startva,count,offset=struct.unpack('<IHH5I',raw)
                header=dict(Next=nxt,Size=size,Flags=flags,unused08=unused0,unused0c=unused1,StartVa=startva,ByteCount=count,ByteOffset=offset)
                frame['header_checks']=dict(pointer_ECX_equals_EAX=before[1]==before[0],Next0=nxt==0,StartVa=startva==(frame['VA']&~4095),ByteCount=count==frame['length'],ByteOffset=offset==(frame['VA']&4095),Size=size>=28 and(size-28)%4==0)
                if not all(frame['header_checks'].values()):header_failures.append(dict(tsc=e['tsc'],pointer=before[0],checks=frame['header_checks']))
            frame['header_readable']=readable;frame['header']=header;pointer=before[0];old=latest.get(pointer)
            reuse='first_observed_allocation'
            if old is not None:
                prior=generations[old]
                if prior.get('free_entry_tsc')is not None:
                    reuse='reuse_after_free_entry_before_its_observed_return'if prior.get('free_return_tsc')is None else'reuse_after_observed_free_return'
                else:reuse='UNRESOLVED_repeat_pointer_without_observed_IoFreeMdl_entry'
            gid=len(generations);generations.append(dict(id=gid,pointer=pointer,allocate_entry_tsc=frame['entry_tsc'],allocate_return_tsc=e['tsc'],phase=frame['phase'],identity=frame['identity'],header=header,
                state='OBSERVED_ALLOCATED',previous_generation=old,reuse_class=reuse,providers=frame['providers'],pop_observations=frame['pop_observations']))
            active[pointer]=gid;latest[pointer]=gid;frame['generation_id']=gid;continue
        if label=='free-return':
            frame=find(frees,identity,esp,args[0],'free_return_without_entry',e)
            if frame is None:continue
            frame.update(return_tsc=e['tsc'],return_ESP_checked=after[4]==((esp+8)&0xffffffff),pointer_argument_matches=args[1]==frame['pointer'])
            if not frame['return_ESP_checked']or not frame['pointer_argument_matches']:unmatched.append(dict(kind='free_return_frame_mismatch',tsc=e['tsc'],pointer=frame['pointer']))
            gid=frame['generation_id']
            if gid is not None:
                generations[gid].update(free_return_tsc=e['tsc'],state='OBSERVED_IoFreeMdl_RETURNED',free_providers=frame['providers'])
                if active.get(frame['pointer'])==gid:active.pop(frame['pointer'])
            provider_rows.append(dict(kind='free_invocation',**frame));continue
        if label=='native-pop-return'and args[0]==0x80111710 and before[1]==0x8014f290:
            if allocs[identity]:allocs[identity][-1]['pop_observations'].append(dict(tsc=e['tsc'],pointer=before[0],returned_EAX=after[0],head=before[1]))
            continue
        if label=='native-push-return'and args[0]==0x80112298 and before[1]==0x8014f290:
            if frees[identity]:frees[identity][-1]['providers'].append(dict(label=label,tsc=e['tsc'],pointer=before[2],availability_linearization_not_assumed_at_return=True))
            continue
        if label.startswith('allocate-')and allocs[identity]:
            frame=allocs[identity][-1]
            if before[5]!=(frame['entry_ESP']-4)&0xffffffff:continue
            if label.startswith('allocate-before-')and label!='allocate-before-pop':frame['providers'].append(dict(label=label,tsc=e['tsc'],request_arguments=args[:3],ESI=before[6]))
            elif label.startswith('allocate-after-'):frame['providers'].append(dict(label=label,tsc=e['tsc'],returned_EAX=before[0],common_join_not_proof_of_callback_execution=label=='allocate-after-callback'))
            continue
        if label.startswith('free-')and frees[identity]:
            frame=frees[identity][-1]
            if label.startswith('free-before-')or label.startswith('free-after-'):frame['providers'].append(dict(label=label,tsc=e['tsc'],argument0=args[0],ESI=before[6],EDX=before[2]))
    right_alloc=[f for frames in allocs.values()for f in frames];right_free=[f for frames in frees.values()for f in frames];cap=events>=100000
    return dict(target_events=events,event_cap_reached_or_ambiguous=cap,
        counts=[dict(phase=k[0],target=k[1],events=v)for k,v in sorted(counts.items())],allocate_invocations=len(entries),completed_allocate_invocations=sum('return_tsc'in f for f in entries),
        allocation_generations=len(generations),free_invocations_completed=len(provider_rows),repeat_pointer_classes=dict(Counter(g['reuse_class']for g in generations)),
        bad_identity_events=bad_identity,instruction_fault_events=faults,header_failures=header_failures,unmatched_or_left_censored=unmatched,
        right_censored_allocations=right_alloc,right_censored_frees=right_free,invocations=entries,generations=generations,free_completed_frames=provider_rows)


def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));plan=read(OUT/'MDL-generation-predeclared.json');jp=folder/'V57MDL.BIN';assert sha(jp)==meta['journal_sha256'];j=struct.unpack('<4096I',jp.read_bytes())
    checks=dict(magic=j[0]==0x57d65a7a,finished=j[2]==0x57d6d00d,no_errors=j[1]==0,thread=bool(j[3]),buffers=bool(j[7]and j[8]),freed=j[9]==j[10]==1,
        own_exe=meta['diagnostic_exe_sha256']==plan['exe_sha256'],observer=meta['observer_sha256']==read(OUT/'aggregate-ROM-r2-qualification.json')['qualified_exe_sha256'],CPU386=meta['CPU'].get('family')=='am386dx'and meta['CPU'].get('hz')==40000000 and meta['CPU'].get('cpu_debug_regs_486')==0,runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    jobs=[]
    for job in range(4):
        if job>=2 and not j[5]:jobs.append(dict(job=job,optional_NTFS_absent=j[6]==1,executed=False));continue
        h=16+job*16;size=8192 if job%2==0 else 131072;rows=[]
        for n in range(16):
            a=256+job*256+n*16;good=list(j[a:a+9])==[n,0,1,size,1,0,1,size,0]and list(j[a+9:a+12])==[0,0,0];rows.append(dict(round=n,passed=good,raw=list(j[a:a+12])))
        jobs.append(dict(job=job,executed=True,phase=46+job,size=size,drive=chr(j[h]),checks=dict(owned=j[h+1]==1,no_create_error=j[h+2]==0,identity=j[h+3]==46+job and j[h+4]==size,
            rounds=j[h+5]==16,closed=j[h+6]==1,deleted=j[h+7]==1,data=all(x['passed']for x in rows)),rows=rows))
    checks['files']=all(all(x['checks'].values())if x['executed']else x['optional_NTFS_absent']for x in jobs)
    trace=folder/'phase-and-init-events.jsonl';correlated=correlate_trace(plan,trace)
    summary=dict(time_UTC=utcnow(),checks=checks,functional_workload_pass=all(checks.values()),jobs=jobs,**correlated,
        exact_generation_correlation_not_assumed_from_aggregate_balance=True,provider_reuse_before_IoFreeMdl_return_can_be_legitimate=True,
        provider_linearization_fault_cleanup_ownership_and_full_allocation_extent_not_certified=True,header_samples64bytes_not_full_PFN_array=True,
        no_free_return_dereference_introduced=True,no_candidate_or_MDL_change_loaded=True,no_OS_speedup_or_admission=True,
        journal_sha256=sha(jp),trace_sha256=sha(trace),analyzer_sha256=sha(Path(__file__)),protocol_sha256=sha(OUT/'MDL-generation-predeclared.json'))
    emit(name+'-analysis.json',summary)
    print('MDL generation trace: workload',all(checks.values()),'events',correlated['target_events'],'allocated generations',correlated['allocation_generations'],'free completions',correlated['free_invocations_completed'],'cap',correlated['event_cap_reached_or_ambiguous'],'header failures',len(correlated['header_failures']),'identity',correlated['bad_identity_events'],flush=True)


if __name__=='__main__':main(sys.argv[1])
