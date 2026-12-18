"""Associate real IShellFolder calls with allocator generations, allowing overlap."""
from v51_common import *
from collections import Counter,defaultdict
def main():
    name='SHELL-lifecycle386-r2';folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    raw=(folder/'V51LIFE.BIN').read_bytes();j=struct.unpack('<32768I',raw)
    assert j[0]==0x5102da7a and j[2]==0 and j[3]==0x5102d00d
    pid,main_tid=j[8:10];journal=[list(j[64+i*16:80+i*16])for i in range(j[1])]
    bound=[r for r in journal if r[0]==3];regions=[r for r in journal if r[0]==8];releases=[r for r in journal if r[0]==7]
    assert len(bound)==len(regions)==len(releases)==72
    for row in regions:
        _,pointer,repeat,object_query,stack_query,heap_valid,heap_allocation,stack_allocation,region_base,size,state,protect,stack_base,stack_limit,sp,heap=row
        assert object_query and stack_query and heap_valid and heap_allocation!=stack_allocation and state==0x1000
        assert protect==4 and pointer%4==0 and region_base<=pointer and pointer+0x38<=region_base+size
        assert stack_allocation<=stack_limit<=sp<stack_base and not(stack_allocation<=pointer+12<stack_base)
    concurrent=[r for r in journal if r[0]==6];assert len(concurrent)==1
    assert concurrent[0][3]<4 and concurrent[0][4]==0 and concurrent[0][5:8]==[1,4,128]
    targets=read(ROOT/'performance-v49/observer-contract-r2.json')['targets'];trace=folder/'lifecycle-events.jsonl'
    epochs={};generation=Counter();objects=[];pending=defaultdict(list);main_calls=[];external=Counter();counts=Counter()
    def process(x):return tuple(x['identity'][1:3]+x['identity'][4:6])
    def thread(x):return process(x)+tuple(x['identity'][3:4]+x['identity'][6:8])
    event_count=0
    for n,line in enumerate(trace.open(encoding='utf-8')):
        x=json.loads(line)
        if x['type']!='event':continue
        event_count+=1;label=targets[x['id']]['label'];counts[label]+=1
        if not label in ['allocation_return','constructed','increment_call','decrement_call','increment_return_reload','decrement_return','free_call','free_return']:continue
        assert not x['fault'] and x['identity'][-1]==1
        proc=process(x);tk=thread(x);regs=x['before'];args=x['args']
        if label=='allocation_return':
            base=regs[0]
            if not base:continue
            key=(proc,base);assert key not in epochs or epochs[key]['freed']
            generation[key]+=1;o=dict(process=list(proc),pid=x['identity'][2],base=base,generation=generation[key],allocated_at=n,constructed=False,inc=0,dec=0,freed=False,external_calls=0,count_physical=set(),pending=0)
            epochs[key]=o;objects.append(o)
        elif label=='constructed':
            o=epochs[(proc,regs[6])];assert not o['constructed']and x['memory'][3]==[1,1];o['constructed']=True;o['constructed_at']=n
        elif label in ['increment_call','decrement_call']:
            o=epochs[(proc,x['operand']-12)];assert o['constructed']and not o['freed'];kind='inc'if label=='increment_call'else'dec'
            for stack in pending.values():
                for item in stack:
                    if item['object']is o:item['overlap']=True
            item=dict(object=o,start=n,overlap=o['pending']>0,call=x)
            pending[(tk,kind)].append(item);o['pending']+=1;o['count_physical'].add(x['physical'])
            caller=args[2]
            if o['pid']==pid and kind=='inc'and 0x61000000<=caller<0x61200000:
                o['external_calls']+=1;external[(x['identity'][3],caller)]+=1
                if x['identity'][3]==main_tid:main_calls.append(dict(event=n,caller=caller,object=o))
        elif label in ['increment_return_reload','decrement_return']:
            kind='inc'if label=='increment_return_reload'else'dec';stack=pending[(tk,kind)];assert stack;item=stack.pop();o=item['object'];o['pending']-=1;o[kind]+=1
            if o['pending']==0:
                net=1+o['inc']-o['dec']
                actual=x['after_regs'][0]if kind=='inc'else x['memory'][3][1]
                assert actual==net,(n,kind,actual,net)
        elif label=='free_call':
            o=epochs[(proc,regs[7])];assert not o['freed']and o['pending']==0 and 1+o['inc']-o['dec']==0 and args[2]==o['base']
            pending[(tk,'free')].append(dict(object=o,start=n))
        elif label=='free_return':
            item=pending[(tk,'free')].pop();o=item['object'];assert regs[0]!=0;o['freed']=True;o['freed_at']=n
    assert not any(pending.values())
    retcounts=Counter(x['caller']for x in main_calls);sites=[address for address,count in retcounts.items()if count==72];assert len(sites)==1,retcounts
    bound_calls=[x for x in main_calls if x['caller']==sites[0]];assert len(bound_calls)==72
    bindings=[]
    for row,call,release in zip(bound,bound_calls,releases):
        o=call['object'];assert row[4]==o['base']==release[1] and row[7]==1
        assert o['pid']==pid and o['constructed_at']<call['event']
        if release[5]:assert o['freed']and o['freed_at']>call['event']
        bindings.append(dict(pointer=row[4],journal_binding_repeat=row[5],allocator_generation=o['generation'],
            constructed_at=o['constructed_at'],first_client_AddRef_at=call['event'],freed_at=o.get('freed_at'),
            baseline_references=row[6],final_Release_result=release[4],zero_destruction=bool(release[5])))
    for o in objects:
        o['count_physical']=sorted(o['count_physical']);o['final_observed_reference_balance']=1+o['inc']-o['dec'];assert not o['freed']or o['final_observed_reference_balance']==0
    workloads=[o for o in objects if o['pid']==pid];addresses={o['base']for o in workloads}
    emit('SHELL-real-lifecycle-analysis.json',dict(passed=True,
        decision='Real factory/COM holder/heap/stack premises reconciled for the observed workload; no universal SEH or all-client claim',
        journal_sha256=sha(folder/'V51LIFE.BIN'),trace_sha256=sha(trace),events=event_count,
        actual_windows_directory=bytes(raw[16*4:32*4]).decode('utf-16-le').split('\0')[0],actual_system_directory=bytes(raw[32*4:48*4]).decode('utf-16-le').split('\0')[0],workload_PID=pid,main_TID=main_tid,real_bindings=72,real_memory_and_heap_checks=72,
        concurrent_worker_AddRefs=512,concurrent_anchor_retained=True,bindings=bindings,
        actual_allocator_generations_used=True,pointer_repeat_not_assumed_generation=True,
        workload_allocations=len(workloads),workload_frees=sum(o['freed']for o in workloads),
        workload_address_reuses=len(workloads)-len(addresses),
        zero_final_bound_object_releases=sum(x['zero_destruction']for x in bindings),
        observed_external_AddRef_call_sites=[dict(TID=key[0],return_PC=key[1],calls=count)for key,count in external.items()],
        trace_counts=dict(counts),objects=objects,overlapping_API_intervals_allowed=True,
        live_objects_at_capture_end=sum(not o['freed']for o in objects),
        protected_system_SHELL32_not_replaced=True,system_optimization_integrated=False,
        raw_SEH_and_debug_context_equivalence_not_implied=True))
    print('Real IShellFolder:',len(bindings),'bindings;',len(workloads),'allocations;',len(workloads)-len(addresses),'actual address reuses; 512 concurrent AddRefs; heap/stack checks passed',flush=True)
if __name__=='__main__':main()
