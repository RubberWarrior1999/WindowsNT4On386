"""Bounded protocol models for original UP ADD-low / ADC-high statistic.

Reuses byte binding and normal contract; no CPU tests replayed. Participants,
instruction atomicity and per-context carry restoration are explicit assumptions.
"""
from v56_common import *
from formal_guard_v56 import prove
import z3
from itertools import combinations

def orders(n):
    for positions in combinations(range(2*n),n):
        chosen=set(positions);yield tuple(0 if i in chosen else 1 for i in range(2*n))

def query(name,bad,pre=None):
    result=prove(name,z3.BoolVal(True)if pre is None else pre,bad,timeout_ms=10000)
    emit('statistic-concurrency/'+name+'.json',result);return result

def main():
    original=read(OUT/'native-contracts/AddLargeStatistic-UP-normal.json')
    x=z3.BitVec('Statistic_initial',64);d=[z3.BitVec('Statistic_delta_A',32),z3.BitVec('Statistic_delta_B',32)]
    expected=x+z3.ZeroExt(32,d[0])+z3.ZeroExt(32,d[1]);normal=[]
    for n,order in enumerate(orders(2)):
        lo=z3.Extract(31,0,x);hi=z3.Extract(63,32,x);stage=[0,0];carry=[None,None]
        for who in order:
            if stage[who]==0:
                total=z3.ZeroExt(1,lo)+z3.ZeroExt(1,d[who]);lo=z3.Extract(31,0,total);carry[who]=z3.Extract(32,32,total)
            else:hi=hi+z3.ZeroExt(31,carry[who])
            stage[who]+=1
        result=query('Statistic-UP-instruction-interleaving-'+str(n),z3.Concat(hi,lo)!=expected)
        assert result['accepted'];normal.append(dict(order=list(order),proof=result))
    # A reader between the two native instructions can observe a value which is
    # neither the old nor new complete counter, even though aggregate addition
    # completes correctly under the above serialized-instruction assumptions.
    old=z3.BitVec('Statistic_torn_old',64);delta=z3.BitVec('Statistic_torn_delta',32)
    transient=z3.Concat(z3.Extract(63,32,old),z3.Extract(31,0,old)+delta);new=old+z3.ZeroExt(32,delta)
    torn=query('Statistic-UP-not-atomic-64-read',z3.And(transient!=old,transient!=new),z3.And(z3.Extract(31,0,old)==0xffffffff,delta==1))
    assert torn['status']=='COUNTEREXAMPLE'
    # Two processors may overlap each unlocked RMW itself. This model separates
    # its read and write halves and retains each processor's own CF.
    mp=[];bad_count=0
    for n,order in enumerate(orders(4)):
        lo=z3.Extract(31,0,x);hi=z3.Extract(63,32,x);stage=[0,0];low_read=[None,None];high_read=[None,None];carry=[None,None]
        for who in order:
            step=stage[who]
            if step==0:low_read[who]=lo
            elif step==1:
                total=z3.ZeroExt(1,low_read[who])+z3.ZeroExt(1,d[who]);lo=z3.Extract(31,0,total);carry[who]=z3.Extract(32,32,total)
            elif step==2:high_read[who]=hi
            else:hi=high_read[who]+z3.ZeroExt(31,carry[who])
            stage[who]+=1
        result=query('Statistic-unlocked-MP-halves-'+str(n),z3.Concat(hi,lo)!=expected)
        assert result['status']in ['PROVED_NONVACUOUS','COUNTEREXAMPLE']
        bad_count+=result['status']=='COUNTEREXAMPLE';mp.append(dict(order=list(order),proof=result))
    emit('statistic-concurrency/summary.json',dict(source_normal_contract_sha256=sha(OUT/'native-contracts/AddLargeStatistic-UP-normal.json'),
        UP_instruction_interleavings=normal,UP_correct_completed_total=6,reader_torn_negative=torn,
        MP_split_RMW_interleavings=mp,MP_negative_count=bad_count,MP_total=70,
        assumptions=['Two live same-generation counters and two uint32 positive additions modulo64','UP interleaves only at complete ADD/ADC instruction boundaries',
            'Each interrupted context has its own correctly restored CF','Ordinary aligned RAM, no alias or fault in RMW, no object reuse'],
        original_UP_not_a_linearizable_64bit_read_or_MP_implementation=True,
        no_NMI_DMA_memory_order_physical_bus_or_Windows_lifetime_certificate=True,
        prior_252_schedule_model_and_210_negatives_not_replaced_or_replayed=True,no_optimization_admitted=True))
    print('Statistic:6 instruction-boundary totals proved; torn reader retained;',bad_count,'of70 unlocked MP-half schedules have counterexamples',flush=True)

if __name__=='__main__':main()
