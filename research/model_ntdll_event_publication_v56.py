from v56_common import *
from itertools import combinations

def orders(a,b):
    for indices in combinations(range(a+b),a):
        indices=set(indices);yield [0 if n in indices else 1 for n in range(a+b)]

def simulate(order,atomic=True,boolean_return=False):
    slot=0;opened=set();closed=set();local=[{},{}];progress=[0,0];trace=[]
    ops=['create','CAS','close']if atomic else['create','read','store','close']
    for actor in order:
        op=ops[progress[actor]];progress[actor]+=1;handle=actor+1
        if op=='create':opened.add(handle)
        elif op=='CAS':
            old=slot
            if old==0:slot=handle
            local[actor]['result']=(1 if old==0 else 0)if boolean_return else old
        elif op=='read':local[actor]['result']=slot
        elif op=='store':
            if local[actor]['result']==0:slot=handle
        elif op=='close'and local[actor]['result']!=0:
            assert handle in opened;opened.remove(handle);closed.add(handle)
        trace.append(dict(actor=actor,operation=op,shared_slot=slot,open_handles=sorted(opened),closed_handles=sorted(closed),result=local[actor].get('result')))
    return dict(order=order,valid=slot!=0 and opened=={slot}and slot not in closed,trace=trace)

def main():
    image=pe((REF/'sources/ntdll.dll').read_bytes());original=pe((ROOT/'performance-v55/original-sources/ntdll.dll').read_bytes())
    raw=image.get_data(0xccf8,0xe4);assert raw==original.get_data(0xccf8,0xe4)
    assert image.get_data(0xcdc4,8)==bytes.fromhex('f00fb11185c07408')
    assert image.get_data(0xcdcf,5)==bytes.fromhex('e880aaffff')
    good=[simulate(o)for o in orders(3,3)];broken=[simulate(o,False)for o in orders(4,4)];wrong=[simulate(o,True,True)for o in orders(3,3)]
    assert all(r['valid']for r in good)
    assert any(not r['valid']for r in broken)and any(not r['valid']for r in wrong)
    emit('NTDLL/lazy-event-publication-protocol.json',dict(source_sha256=sha(REF/'sources/ntdll.dll'),source_helper_RVA=0xccf8,
        helper_bytes_sha256=hashlib.sha256(raw).hexdigest(),original_body_equal=True,
        native_creator_export='ZwCreateEvent',publication_CMPXCHG_RVA=0xcdc4,old_value_TEST_RVA=0xcdc8,loser_ZwClose_call_RVA=0xcdcf,
        original_atomic_old_value_model=good,non_atomic_negative=broken,boolean_return_negative=wrong,
        summary=dict(valid_schedules=len(good),valid_failures=sum(not r['valid']for r in good),
            non_atomic_counterexamples=sum(not r['valid']for r in broken),boolean_return_counterexamples=sum(not r['valid']for r in wrong)),
        assumptions=['One live object generation with initial slot0','Two creators return distinct valid privately-owned handles','CMPXCHG atomic with old target returned in EAX','Close of each losing private handle succeeds'],
        obligations=['Actual native create/close status behavior','No concurrent deletion or reuse','Real assistant atomicity and exceptions','All legitimate participants','Debug observability and memory permissions'],
        no_new_kernel32_NTDLL_or_assistant_binary=True,dynamic_frequency_still_pending=True,
        CMPXCHG_result_cannot_be_replaced_by_boolean_only=True,no_system_admission=True))
    print('NT4 lazy event publication:',len(good),'valid schedules;',sum(not r['valid']for r in broken),'non-atomic negatives;',sum(not r['valid']for r in wrong),'wrong-result negatives; native lifetime/close assumptions explicit')

if __name__=='__main__':main()
