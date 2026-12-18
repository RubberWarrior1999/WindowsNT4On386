from selector_performance_v40 import *
import collections,statistics

def main():
    qualification=json.loads((OUT/'CPU-qualification-complete.json').read_text());assert qualification['passed'];groups=collections.defaultdict(list);sources=[]
    for name in ['selector-timing.json','selector-timing-rep2.json']:
        f=OUT/'costs-r2'/name;d=json.loads(f.read_text());assert d['passed'];sources.append(dict(path=str(f),sha256=core.sha(f.read_bytes())))
        for row in d['results']:groups[(row['CPU'],row['old'],row['new'],row['low_RVA_bits'])].append(row)
    proofs={};rows=[]
    for (cpu,old,new,placement),samples in groups.items():
        if (old,new) not in proofs:
            proof=Lemmas35().prove(bytes.fromhex(old),bytes.fromhex(new));assert proof['proved'],(old,new,proof);proofs[old,new]=proof
        assert len(samples)==6 and len({r['arithmetic_seed'] for r in samples})==3
        rows.append(dict(CPU=cpu,old=old,new=new,low_RVA_bits=placement,aliases=samples[0]['aliases'],proof=proofs[old,new],independent_boots=2,operand_seeds=3,old_sample_count=sum(len(r['old_ticks']) for r in samples),new_sample_count=sum(len(r['new_ticks']) for r in samples),cycles_saved_median=statistics.median(r['cycles_saved'] for r in samples),cycles_saved_low=min(r['savings_low'] for r in samples),cycles_saved_high=max(r['savings_high'] for r in samples),reproducible_benefit=all(r['savings_low']>0 for r in samples),runtime_frequency_not_transferred=True,full_OS_speedup_not_measured=True))
    assert len(rows)==40 and all(r['reproducible_benefit'] for r in rows)
    atomic_json(OUT/'qualified-cost-comparison.json',dict(rows=rows,total_PIT_samples=sum(r['old_sample_count']+r['new_sample_count'] for r in rows),sources=sources,qualification_artifact_sha256=core.sha((OUT/'CPU-qualification-complete.json').read_bytes()),measurement_scope='86Box model private PIT complete windows; not hardware cycles or whole-Windows speedup',CPU_selection_independent=True,production_eligible=False))
    print('Forty CPU/window contracts:',len(proofs),'SMT replays; all forty repeatable benefits',flush=True)

if __name__=='__main__':main()
