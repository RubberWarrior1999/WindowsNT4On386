"""Original NT4 UP/MP lineage and bounded concurrency negatives, no image edits."""
from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from itertools import combinations

def schedules(a,b):
    for first in combinations(range(a+b),a):
        first=set(first);yield [0 if i in first else 1 for i in range(a+b)]

def pop_history(order,locked):
    head=1;nexts={1:2,2:0};count=2;progress=[0,0];local=[{},{}];owner=None;trace=[]
    for t in order:
        p=progress[t]
        if p==0 and locked:
            if owner is not None and owner!=t:return None
            owner=t
        if p==0:local[t]['old']=head;action='load head'
        elif p==1:local[t]['next']=nexts[local[t]['old']];action='load next'
        elif p==2:head=local[t]['next'];action='publish head'
        elif p==3:count=(count-1)&0xffffffff;action='decrement counter'
        else:
            action='return / release'
            if locked:owner=None
        progress[t]+=1;trace.append(dict(cpu=t,step=p,action=action,head=head,count=count))
    return dict(returns=[local[t]['old']for t in range(2)],head=head,count=count,trace=trace)

def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);modules=[]
    for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
        path=OUT/'original-sources'/name;image=pe(path.read_bytes());exports={e.name.decode():e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        entries=[]
        for label in ['ExInterlockedAddLargeStatistic','ExInterlockedAddLargeInteger',
            'ExInterlockedPopEntrySList','ExInterlockedPushEntrySList','ExInterlockedCompareExchange64',
            'Exfi386InterlockedIncrementLong','Exfi386InterlockedDecrementLong','InterlockedExchange']:
            at=exports.get(label)
            if at is None:continue
            size=16 if 'Statistic'in label else 32
            entries.append(dict(export=label,RVA=at,instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)
                for i in md.disasm(image.get_data(at,size),at)]))
        fallbacks=[]
        spans=[(0x3e368,0x3e37a),(0x3e37c,0x3e38a),(0x3e3ec,0x3e41e),(0x3e428,0x3e45a)] if name=='ntoskrnl.exe' else [(0x4129c,0x412c4),(0x412c4,0x412ec),(0x4134c,0x4139b)]
        for lo,hi in spans:
            fallbacks.append(dict(start=lo,end=hi,bytes=image.get_data(lo,hi-lo).hex(),
                instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)
                    for i in md.disasm(image.get_data(lo,hi-lo),lo)]))
        modules.append(dict(module=name,sha256=sha(path),entries=entries,native_fallbacks=fallbacks))
    unlocked=[];locked=[]
    for order in schedules(5,5):
        u=pop_history(order,False);unlocked.append(u)
        l=pop_history(order,True)
        if l is not None:locked.append(l)
    bad=[r for r in unlocked if sorted(r['returns'])!=[1,2]or r['head']!=0 or r['count']!=0]
    assert bad and locked and all(sorted(r['returns'])==[1,2]and r['head']==0 and r['count']==0 for r in locked)
    stats=[]
    for order in schedules(2,2):
        low=0xffffffff;high=0;progress=[0,0];carry=[0,0];trace=[]
        for t in order:
            if progress[t]==0:
                value=low+1;low=value&0xffffffff;carry[t]=value>>32
            else:high=(high+carry[t])&0xffffffff
            progress[t]+=1;trace.append(dict(cpu=t,half=progress[t]-1,value=(high<<32)|low))
        assert ((high<<32)|low)==0x100000001
        stats.append(trace)
    assert any(r['value']==0 for trace in stats for r in trace)
    emit('native-UP-MP-concurrency-audit.json',dict(original_modules=modules,
        UP_CLI_scope='Masks local maskable interrupts only; conditional serialization against same-CPU participants, not other CPUs, NMI or DMA',
        MP_fallback_mechanism='Caller-supplied shared lock acquired with 386-native LOCK BTS; interrupt state restored while busy-polling; release byte store; detailed machine ordering/lifetime obligations remain',
        pop_model=dict(all_252_five_step_interleavings=len(unlocked),unlocked_violations=len(bad),
            first_duplicate_or_corrupt_history=bad[0],shared_lock_admissible_schedules=len(locked),
            shared_lock_all_serialized=True,
            atomic_counter_decrement_assumed_strengthens_negative=True,
            bounded_model_not_actual_MP_binary_certificate=True),
        large_statistic_model=dict(all_six_two_step_interleavings=stats,final_accumulation_correct=True,
            intermediate_torn_64_bit_value_exists=True,
            independently_locked_halves_not_single_64_bit_linearization=True,
            condition='Resident coherent ordinary RAM, atomic low/high updates, per-execution carry preserved; no read-atomicity inferred'),
        modern_documents_not_used_as_NT4_ABI_certificates=True,
        modern_primary_comparison_sources=[
            'https://learn.microsoft.com/en-us/cpp/intrinsics/interlockedaddlargestatistic',
            'https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedaddlargestatistic',
            'https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-exinterlockedcompareexchange64'],
        W2000_XP386_transfer='Re-establish API/ABI, lock existence and all participants, hardware feature selector, residency/lifetime, exception/debug contracts independently. CLI-only UP fallback cannot replace absent shared MP lock.',
        code_binary_offsets_layouts_and_certificates_not_transferred=True,
        replacement_admitted=False,system_integrated=False))
    print('Native concurrency audit:',len(unlocked),'UP-on-two-CPU schedules,',len(bad),'violations;',len(locked),'shared-lock schedules serialized',flush=True)
    for m in modules:
        e=next(x for x in m['entries']if x['export']=='ExInterlockedAddLargeStatistic')
        print(m['module'],hex(e['RVA']),[(i['bytes'],i['asm'])for i in e['instructions'][:4]],flush=True)

if __name__=='__main__':main()
