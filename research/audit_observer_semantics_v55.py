from v55_common import *

def main():
    common=ROOT/'performance-v44/observer-r2/386_common.c';text=common.read_text()
    start=text.index('x86_int(int num)');end=text.index('\n}',start)+2;body=text[start:end]
    assert 'nt4_ud43_signal()'in body and 'pmodeint_2386(num, 0)'in body and 'cycles -= 70'in body
    assert 'performance-v44/observer-r2/386_common.c.obj'in(OUT/'aggregate-observer-r2/link.rsp').read_text()
    prior=ROOT/'superopt-v43/Windows-analysis.json';analysis=read(prior)
    row=next(r for r in analysis['results']if r['case']=='am386-dx40-performance-v43-B6')
    assert row['profile']['images']['ntdll.dll']['sha256']==sha(REF/'sources/ntdll.dll')
    sample=[r for r in row['profile']['rows']if r['module']=='ntdll.dll'and r['rva']==0x7716]
    historic=dict(attempts=sum(r['attempts']for r in sample),actual_UD_requests=sum(r['UD']for r in sample),
        same_context_user_returns=sum(r['user_returns']for r in sample),opcode_debit=sum(r['opcode_debit']for r in sample))
    assert historic['actual_UD_requests']>0
    current=read(OUT/'selected-route-steady386-r2-predicate-analysis.json')
    native=current['NTDLL']['RtlTryEnter-CMPXCHG-attempt'];assert native['attempts']>0 and native['faults']==0
    emit('observer-counter-and-UD-semantics.json',dict(actual_linked_common_source=str(common.relative_to(ROOT)),
        linked_common_source_sha256=sha(common),dispatch_source_sha256=sha(OUT/'aggregate-observer-r2/386.c'),
        vector6_source_body=body,
        observation='x86_int can deliver #UD synchronously without leaving cpu_state.abrt set; no-abort completion is not architectural retirement or absence of exception',
        current_NTDLL_CMPXCHG_observations=native,
        historical_same_NTDLL_vector6_observations=historic,historical_analysis_sha256=sha(prior),
        historical_source_not_called_same_period_data=True,
        body_debit='One interpreter opcode body, including synchronous vector-delivery cost when performed there; not total software worker, scheduler or whole API time',
        entries_returns_attempts_vector_requests_and_retirement_remain_separate=True,
        current_counts_not_used_to_assert_native_CMPXCHG_on386=True,
        no_accepted_result_replayed_or_silently_reclassified=True))
    print('Observer semantics bound: no-abort != retirement; historical same NTDLL TryEnter',historic,'; current attempts',native,flush=True)

if __name__=='__main__':main()
