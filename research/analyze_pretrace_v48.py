from v48_common import *
from collections import Counter

def main():
    result=read(OUT/'pretrace-baseline-r3-result.json');p=Path(result['trace']);assert sha(p)==result['trace_sha256']
    events=[];truncated=False
    for line in p.read_text().splitlines():
        x=json.loads(line)
        if x.get('truncated'):truncated=True
        else:events.append(x)
    assert events and all(x['cpl']==3 for x in events)
    specs=read(OUT/'pretrace-contract-r2.json')['targets'];rows=[]
    for id,s in enumerate(specs):
        a=[x for x in events if x['id']==id];width=s['width'];mask=(1<<width)-1;values=[x['value']&mask for x in a if x['readable']]
        signed=[v if v<(1<<(width-1))else v-(1<<width)for v in values]
        identities={tuple(x['identity'][3:11])+ (x['cr3'],)for x in a}
        hist=Counter(values);top=[dict(value=hex(v),count=n)for v,n in hist.most_common(16)]
        rows.append(dict(target=s,attempts=len(a),readable=sum(x['readable']for x in a),identity_statuses=dict(Counter(x['identity'][-1]for x in a)),process_thread_CR3_identities=len(identities),
            operand_addresses=len({x['operand']for x in a})if s['kind']==0 else None,value_histogram_top16=top,unique_values=len(hist),
            signed_min=min(signed)if signed else None,signed_max=max(signed)if signed else None,
            categories=dict(negative=sum(v<0 for v in signed),zero=sum(v==0 for v in signed),small_positive=sum(0<v<=255 for v in signed),large_positive=sum(v>255 for v in signed)),
            popcount_histogram=dict(Counter(v.bit_count()for v in values)),runtime_full_image_or_allocation_epoch_certificate=False))
    assert not truncated
    emit('real-operand-analysis.json',dict(rows=rows,total_attempts=len(events),trace_sha256=sha(p),truncated=truncated,
        first_event_model_tsc=min(x['tsc']for x in events),last_event_model_tsc=max(x['tsc']for x in events),
        pre_dispatch_attempts_not_retirements=True,byte_attested_preferred_addresses_only=True,relocated_or_other_process_mappings_can_be_missed=True,
        full_dynamic_frequency_certified=False,allocation_free_or_map_epochs_captured=False,pointer_reuse_not_object_identity=True,
        no_guest_memory_written_by_observer=True,not_a_performance_or_stability_reference=True))
    print('Real operands:',[(x['target']['module'],hex(x['target']['rva']),x['attempts'],x['signed_min'],x['signed_max'])for x in rows])
if __name__=='__main__':main()
