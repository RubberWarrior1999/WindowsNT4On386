"""Trace matching by thread birth, frame and return, with explicit censoring."""
from v58_common import *
from MDL_owner_key_v58 import owner_key
from collections import Counter,defaultdict


def correlate_trace(plan,trace):
    targets={r['id']:r for r in plan['targets']};entries=[];allocs=defaultdict(list);frees=defaultdict(list);generations=[];active={};latest={};unmatched=[];provider_rows=[];counts=Counter();phase=0;events=0;bad_identity=0;faults=[];header_failures=[]
    def key(event):
        nonlocal bad_identity
        identity,reason=owner_key(event)
        if identity is None:bad_identity+=1;return None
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
            frame=dict(execution_context=dict(CR3=e['dir'],APC_process=e['owner_identity58']['APC_process'],APC_PID=e['owner_identity58']['APC_PID']),entry_tsc=e['tsc'],phase=phase,identity=list(identity),entry_ESP=esp,return_PC=args[0],VA=args[1],length=args[2],secondary=args[3]&255,providers=[],pop_observations=[])
            allocs[identity].append(frame);entries.append(frame);continue
        if label=='free-entry':
            pointer=args[1];gid=active.get(pointer)
            if gid is not None and generations[gid]['state']=='FREE_IN_PROGRESS':
                unmatched.append(dict(kind='free_overlap_without_observed_new_allocation',pointer=pointer,tsc=e['tsc'],phase=phase));gid=None
            frame=dict(execution_context=dict(CR3=e['dir'],APC_process=e['owner_identity58']['APC_process'],APC_PID=e['owner_identity58']['APC_PID']),entry_tsc=e['tsc'],phase=phase,identity=list(identity),entry_ESP=esp,return_PC=args[0],pointer=pointer,generation_id=gid,providers=[])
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

