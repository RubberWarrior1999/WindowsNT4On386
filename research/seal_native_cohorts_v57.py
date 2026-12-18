"""Hash completed native cohort files without copying RAM or replaying tests."""
from v57_common import *

def main():
    assert read(OUT/'native-followups-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'zero20-PIT-resource-wait.json')['state']=='COMPLETED'
    outputs=[]
    for relative in ['full-service-PIT/qualification/r1','full-service-PIT/measurement/r1','AddLarge-DB/r1',
        'context-zero20-PIT/qualification/r1','context-zero20-PIT/measurement/r1']:
        folder=OUT/relative;result=read(folder/'reports/rom/result.json');rows=[]
        for p in sorted(folder.rglob('*')):
            if p.is_file():rows.append(dict(path=str(p.relative_to(ROOT)),bytes=p.stat().st_size,sha256=sha(p)))
        name=relative+'-content-receipt.json'
        emit(name,dict(time_UTC=utcnow(),cohort=relative,source_result_sha256=sha(folder/'reports/rom/result.json'),
            marker=result['marker'],records_completed=result['records_completed'],files=rows,
            stopped_snapshot_flag=result['stopped_snapshot'],no_atomic_live_RAM_capture_claim=True,
            closed_outputs_hashed_now_no_prior_RAM_hash_claim=True,no_dense_copies_or_experiment_replay=True))
        outputs.append(dict(receipt=name,sha256=sha(OUT/name),files=len(rows)))
    emit('native-cohort-content-receipts.json',dict(time_UTC=utcnow(),cohorts=outputs,budget=budget()))
    print('Native5completed cohorts content-hashed, allRAM/traces/ROM/logs retained; no dense copies or replay',flush=True)

if __name__=='__main__':main()
