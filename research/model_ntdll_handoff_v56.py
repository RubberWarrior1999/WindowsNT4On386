"""New bounded two-party source protocol model, not a whole critical-section certificate."""
from v56_common import *
from itertools import combinations

def orders(a,b):
    for positions in combinations(range(a+b),a):
        positions=set(positions);yield [0 if n in positions else 1 for n in range(a+b)]

def simulate(order,reordered=False,atomic=True):
    lock=0;owner=1;rec=1;wake=False;waiting=False;got=False;progress=[0,0];tmp=[None,None];trace=[]
    a=['rec0','owner0','release']if atomic else['rec0','owner0','release_read','release_write']
    if reordered:a=['rec0','release','owner0']
    b=['acquire','owner2','rec1']if atomic else['acquire_read','acquire_write','owner2','rec1']
    for who in order:
        op=(a if who==0 else b)[progress[who]];progress[who]+=1
        if op=='rec0':rec=0
        elif op=='owner0':owner=0
        elif op=='release':lock-=1;wake=lock>=0
        elif op=='release_read':tmp[0]=lock
        elif op=='release_write':lock=tmp[0]-1;wake=lock>=0
        elif op=='acquire':lock+=1;got=lock==0;waiting=not got
        elif op=='acquire_read':tmp[1]=lock
        elif op=='acquire_write':lock=tmp[1]+1;got=lock==0;waiting=not got
        elif op=='owner2'and got:owner=2
        elif op=='rec1'and got:rec=1
        trace.append(dict(actor=who,operation=op,LockCount=lock,owner=owner,recursion=rec,wake_required=wake,wait_required=waiting,fast_acquired=got))
    valid=(lock==0 and owner==2 and rec==1 and not waiting)if got else(lock==0 and owner==0 and rec==0 and waiting and wake)
    return dict(order=order,valid=valid,trace=trace)

def main():
    image=pe((REF/'sources/ntdll.dll').read_bytes())
    assert image.get_data(0x76db,7)==bytes.fromhex('89420cf0ff4a04')
    assert image.get_data(0x7611,4)==bytes.fromhex('f0ff4204')
    positive=[simulate(o)for o in orders(3,3)]
    reorder=[simulate(o,True)for o in orders(3,3)]
    unlocked=[simulate(o,False,False)for o in orders(4,4)]
    assert all(r['valid']for r in positive)
    assert any(not r['valid']for r in reorder)and any(not r['valid']for r in unlocked)
    emit('NTDLL/bounded-handoff-order-model.json',dict(source_sha256=sha(REF/'sources/ntdll.dll'),
        source_release_owner_store_RVA=0x76db,source_release_locked_DEC_RVA=0x76de,source_acquire_locked_INC_RVA=0x7611,
        proper_source_model=positive,owner_store_reordered_negative=reorder,unlocked_RMW_negative=unlocked,
        summary=dict(proper_schedules=len(positive),proper_failures=sum(not r['valid']for r in positive),
            reorder_counterexamples=sum(not r['valid']for r in reorder),unlocked_schedules=len(unlocked),unlocked_counterexamples=sum(not r['valid']for r in unlocked)),
        invariant='After owner release and one entrant: either fast ownership transferred, or a wake is required for that waiter; source owner/recursion stores precede locked release.',
        assumptions=['Two well-formed protocol participants','Ordinary live aligned object','Native LOCK operations modeled as indivisible','Source publication order retained'],
        wake_call_signal_lifetime_NMI_DMA_and_all_participant_closure_not_proved=True,
        not_a_binary_MP_or_hardware_memory_order_certificate=True,
        previous_252_schedule_210_counterexample_model_not_replayed=True,no_system_candidate_admitted=True))
    print('New NTDLL handoff model:',len(positive),'proper schedules passed;',sum(not r['valid']for r in reorder),'store-order negatives;',sum(not r['valid']for r in unlocked),'unlocked-RMW negatives')

if __name__=='__main__':main()
