from v55_common import *
from build_guest_v55 import build

def main():
    source=ROOT/'system_routes_v55.c'
    emit('system-route-build.json',build(source,OUT/'system-route-lab-r1'))
    emit('system-route-predeclared.json',dict(source_sha256=sha(source),
        obligation='Frequency and bounded cost controls for actually selected NT4 Interlocked fallbacks',
        phases={1:'idle baseline',2:'eight child process create/exit',3:'512 heap allocate/free',
            4:'64 KiB demand-zero/read/write/free',5:'256 KiB private file write/flush/read/delete',
            6:'two legitimate shared section mappings',7:'eight mixed Interlocked concurrent histories',
            8:'identical CAS API A/A controls at three loop lengths',99:'observer final-flush marker'},
        no_StreetChaves_or_DDRAW_test=True,no_system_function_replacement=True,
        ownership='Private live aligned allocation, no free/protection change until workers join; VirtualLock result checked separately',
        history=dict(rounds=8,workers=4,operations_per_worker=4,operations=['Increment','Decrement','ExchangeAdd','Exchange','CompareExchange'],
            oracle='All returns/final state must admit a sequential history respecting thread order and strict real-time order'),
        timing=dict(lengths=[64,1024,4096],groups_per_order=8,orders=['ABBA','BAAB'],records=192,
            arm0_and_arm1_same_original_CAS=True,warmups=8,guest_priority='HIGH/HIGHEST',
            measure='Inclusive original CAS API loop only, no new candidate A/B',
            precision_gate_AA_absolute_p95_at_most_cycles=1,all_extremes_retained=True,
            no_exclusive_scheduler_IRQ_or_other_thread_subtraction=True),
        frequency='Byte-attested entry/completion-no-abort counters, not presumed architectural retirement',
        original_stock_initialization_short_trace_allowed=True,large_per_hit_traces_prohibited=True))
    print('System route workload prepared; no replacement and no game/DirectDraw workload',flush=True)

if __name__=='__main__':main()
