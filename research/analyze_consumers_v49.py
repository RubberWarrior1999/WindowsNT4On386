from v49_common import *
from collections import Counter,defaultdict
def process(x):return tuple(x['identity'][1:3]+x['identity'][4:6])
def thread(x):return process(x)+tuple(x['identity'][3:4]+x['identity'][6:8])
def main():
    r=read(OUT/'observe-baseline-result.json');p=Path(r['trace']);assert sha(p)==r['trace_sha256'];events=[json.loads(l)for l in p.read_text().splitlines()];spec=read(OUT/'observer-contract-r2.json')['targets']
    epochs={};objects=[];pending={};unmatched=[];counts=Counter();gdi=defaultdict(lambda:dict(physical=set(),CAS=0,success=0,failed=0,unlock=0,pebs=set(),owners=set()));gpend={};glock={};gissues=[]
    for n,x in enumerate(events):
        if x['type']!='event':continue
        label=spec[x['id']]['label'];counts[label]+=1;key=process(x);tk=thread(x);regs=x['before'];args=x['args'];assert x['identity'][-1]==1 and not x['fault']
        if label=='allocation_return':
            base=regs[0]
            if not base:continue
            slot=(key,base);generation=1+sum(o['process']==list(key)and o['base']==base for o in objects)
            if slot in epochs and not epochs[slot]['freed']:unmatched.append(dict(event=n,reason='new_allocation_over_live_record'))
            o=dict(process=list(key),base=base,generation=generation,allocated_at=n,constructed=False,increments=0,decrements=0,count=0,freed=False,physical=set());epochs[slot]=o;objects.append(o)
        elif label=='constructed':
            base=regs[6];o=epochs.get((key,base))
            if not o:unmatched.append(dict(event=n,reason='constructor_without_allocation'));continue
            assert x['memory'][3]==[1,1] and x['memory'][0]==[1,0x77cc3680];o['constructed']=True;o['count']=1;o['physical'].add(x['physical'])
        elif label in ['increment_call','decrement_call']:
            base=x['operand']-12;o=epochs.get((key,base))
            if not o or o['freed']:unmatched.append(dict(event=n,reason='operation_without_live_epoch'));continue
            pending[(tk,'inc'if label=='increment_call'else'dec')]=(n,o,x);assert x['word']==o['count'];o['physical'].add(x['physical']-12)
        elif label in ['increment_return_reload','decrement_return']:
            op='inc'if label=='increment_return_reload'else'dec';item=pending.pop((tk,op),None)
            if not item:unmatched.append(dict(event=n,reason='return_without_call'));continue
            start,o,call=item;delta=1 if op=='inc'else-1;expected=(o['count']+delta)&0xffffffff
            assert regs[0]==expected
            if op=='inc':assert x['after_regs'][0]==expected
            o['count']=expected;o['increments'if op=='inc'else'decrements']+=1;o['last_operation_at']=n
        elif label=='free_call':
            o=epochs.get((key,regs[7]));assert o and not o['freed']and o['count']==0 and args[2]==o['base'];pending[(tk,'free')]=(n,o,x)
        elif label=='free_return':
            item=pending.pop((tk,'free'),None);assert item;start,o,call=item;assert regs[0]!=0;o['freed']=True;o['freed_at']=n
        elif label.startswith('GDI_'):
            lock=key+(x['peb']+0xc4,);d=gdi[lock];d['pebs'].add(x['peb']);d['physical'].add(x['PEB_c4'][2]);d['owners'].add(x['teb'])
            if label=='GDI_cache_pointer_publication':assert x['after_regs'][0]==x['peb']+0xc4
            if label=='GDI_lock_CAS_call':
                assert args[0]==x['peb']+0xc4 and args[1]==x['teb']and args[2]==0;gpend[tk]=(lock,x);d['CAS']+=1
            if label=='GDI_lock_CAS_return':
                assert tk in gpend;lk,call=gpend.pop(tk);assert lk==lock;success=regs[0]==call['args'][2];d['success'if success else'failed']+=1
                if success:assert x['PEB_c4'][1]==call['teb'];glock[tk]=lock
            if label=='GDI_unlock':
                assert glock.get(tk)==lock and x['word']==x['teb']and x['after']==0;d['unlock']+=1;glock.pop(tk)
    assert not unmatched and not pending and not gpend and not glock
    for o in objects:assert o['constructed'] and o['count']==1+o['increments']-o['decrements'];o['physical']=sorted(o['physical'])
    addresses={(tuple(o['process']),o['base'])for o in objects};freed=sum(o['freed']for o in objects);live=[o for o in objects if not o['freed']]
    gd=[]
    for lock,d in gdi.items():
        for k in ['physical','pebs','owners']:d[k]=sorted(d[k])
        gd.append(dict(process=list(lock[:-1]),virtual_lock=lock[-1],**d))
    active=[x for x in gd if x['CAS']];assert all(x['CAS']==x['success']==x['unlock']for x in active)
    emit('consumer-lifetime-analysis.json',dict(trace_sha256=sha(p),events=len(events),counts=dict(counts),objects=objects,allocations=len(objects),distinct_process_address_pairs=len(addresses),address_reuses=len(objects)-len(addresses),freed=freed,live_at_capture_end=len(live),live_reference_sum=sum(o['count']for o in live),
        completed_increments=sum(o['increments']for o in objects),completed_decrements=sum(o['decrements']for o in objects),unmatched_events=unmatched,
        full_observed_sequence_conservation=True,heap_allocator_generation_from_allocation_return=True,alloc_free_success_markers_not_full_MM_epoch_proof=True,
        GDI=gd,GDI_CAS_process_generations=len(active),GDI_distinct_physical_lock_words=len({p for x in active for p in x['physical']}),GDI_contended_case_observed=False,
        arbitrary_external_writers_or_SEH_debug_contract_certified=False,first_complete_optimized_consumer_contract_closed=False))
    print('SHELL lifecycle PASS',len(objects),'allocations',len(addresses),'process/address pairs',freed,'freed',len(live),'live; reuses',len(objects)-len(addresses),flush=True)
    print('GDI locks',len(active),'process generations /',len({p for x in active for p in x['physical']}),'physical words',flush=True)
if __name__=='__main__':main()
