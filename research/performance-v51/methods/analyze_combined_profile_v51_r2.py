"""Stream seven existing sites; call-entry counts are not atomic commits."""
from v51_common import *
from collections import Counter
import statistics

def main():
    name=sys.argv[1];folder=OUT/name;trace=folder/'multiplication-events.jsonl'
    manifest=read(OUT/'combined-profile-manifest.json');targets=manifest['targets']
    counts=[0]*7;values=[Counter()for _ in range(7)];costs=[[]for _ in range(7)];bad=[];identities=[set()for _ in range(7)]
    for target in targets:
        image=REF/'consumer-images'/target['module'];assert sha(image)==target.get('image_sha256',target.get('source_sha256'))
        assert pe(image.read_bytes()).get_data(target['rva'],len(bytes.fromhex(target['bytes']))).hex()==target['bytes']
    lines=0
    with trace.open()as stream:
        for line in stream:
            lines+=1;event=json.loads(line)
            if event.get('type')!='event':continue
            i=event['id'];assert 0<=i<7;target=targets[i]
            assert event['pc']==target['pc'];counts[i]+=1
            identities[i].add(tuple(event['identity']))
            if target['category']=='arithmetic':
                width=target['width'];reg=target['reg'];mask=(1<<width)-1;before=event['before'][reg]
                factor=[40,0x7fffffff,3,5][i];expected=((before&mask)*factor)&mask
                if width==16:expected|=before&0xffff0000
                values[i][before&mask]+=1;costs[i].append(event['delta'])
                if event['fault']or not event['sequential']or event['after_regs'][reg]!=expected:
                    bad.append(dict(line=lines,target=i,reason='fault, nonsequential IMUL or wrong product',event=event))
    rows=[]
    for i,target in enumerate(targets):
        row=dict(**target,byte_attested_entry_events=counts[i],observed_identity_tuples=len(identities[i]),
            identity_tuple_is_not_full_mapping_generation_certificate=True,
            count_scope='boot plus directed workload, not a paired causal difference',
            zero_count_does_not_prove_unreachable=True)
        if target['category']=='arithmetic':
            row.update(operand_histogram=sorted(values[i].items()),
                decoded_product_checks=counts[i],observed_single_instruction_cycle_debits=dict(min=min(costs[i]),median=statistics.median(costs[i]),max=max(costs[i]))if costs[i]else None,
                timing_is_original_instruction_model_not_candidate_saving=True)
        else:row.update(native_RMW_commits_not_inferred_from_call_entries=True,pointer_lifetime_not_certified_by_counter=True)
        rows.append(row)
    emit(name+'-combined-profile-analysis.json',dict(trace_sha256=sha(trace),trace_lines=lines,
        manifest_sha256=sha(OUT/'combined-profile-manifest.json'),targets=rows,product_check_failures=bad,
        original_selected_sites=7,catalog_expanded=False,
        observer_ROM_qualification_sha256=sha(PREV/'observer-ROM-qualification.json'),
        architecture='accurate 386 interpreter only',no_complete_code_reader_or_IRQ_DPC_observer_claim=True))
    print(json.dumps(dict(entries=counts,product_failures=len(bad),operand_domains=[len(x)for x in values])),flush=True)

if __name__=='__main__':main()
