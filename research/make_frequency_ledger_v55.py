"""Consolidate exact selected-cohort counts without alias or frontier double counting."""
from v55_common import *
import csv,io

def main():
    path=OUT/'selected-route-steady386-r2-predicate-analysis.json';a=read(path)
    targets=read(OUT/'active-route-targets-r8.json')['targets'];rows=[]
    for t in targets:
        records=[r for r in a['all_PC_phase_CPL_rows']if r['target']==t['id']]
        def total(key,phase=None):return sum(r[key]for r in records if phase is None or r['phase']==phase)
        idle=total('attempts',9);duration=a['phase_durations_guest_seconds'].get('9')
        rows.append(dict(target=t['id'],module=t['module'],RVA=t['RVA'],labels=' | '.join(t['labels']),kind=t['kind'],
            attempts=total('attempts'),completed_no_abrt=total('completed'),abrt_outcomes=total('faults'),
            byte_mismatch=total('byte_mismatch'),idle_attempts=idle,
            idle_entries_per_guest_second=idle/duration if duration else None,
            phase_CPL_records=records))
    assert len({r['target']for r in rows})==len(rows)
    emit('active-frequency-ledger.json',dict(cohort='selected-route-steady386-r2',source_sha256=sha(path),
        phases=a['phase_durations_guest_seconds'],rows=rows,
        semantics='Each row is one instrumented PC, aliases share a row; entries/bodies/returns never added as API calls',
        no_abrt_not_retirement_or_exception_free=True,zero_means_not_observed_in_this_cohort_only=True,
        idle_includes_background_threads=True,no_aggregate_pairing_or_atomicity_claim=True))
    stream=io.StringIO(newline='');fields=[k for k in rows[0]if k!='phase_CPL_records'];writer=csv.DictWriter(stream,fieldnames=fields);writer.writeheader()
    writer.writerows({k:r[k]for k in fields}for r in rows);put(OUT/'active-frequency-ledger.csv',stream.getvalue().encode('utf-8-sig'))
    print('Frequency ledger:',len(rows),'distinct PCs, all phases/CPL retained; no frontier sums')
    for r in rows:
        if r['target']in[1,2,22,24,56,57,58,60]:print(r['labels'],r['attempts'],'idle',r['idle_attempts'])

if __name__=='__main__':main()
