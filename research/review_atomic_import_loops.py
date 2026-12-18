"""Persist manual review of the thirteen imported CompareExchange call sites."""
import json
from audit_atomic_folds import OUT

def main():
    scan=json.loads((OUT/'import-call-sites.json').read_text())
    rows=[]
    for site in scan['sites']:
        if site['api']!='InterlockedCompareExchange':continue
        key=(site['module'],site['call_rva'])
        row={k:site[k] for k in ['module','guest_path','source_sha256','call_rva','backedges_after_call']}
        row['approved_simple_rmw']=False
        if key in [('ws2help.dll','0x1f77'),('ws2help.dll','0x1fec')]:
            row.update(classification='guarded_nonnegative_increment',
                reason='The loop reloads a pointer and count, rejects a negative count with JL, and CASes old+1 only while unchanged. LOCK INC cannot preserve this predicate.',
                counterexample='Read 0; another writer installs 0x80000000 before the atomic operation. A plain INC writes 0x80000001. The original CAS fails and retries into the negative-count guard.')
        elif key==('rpcrt4.dll','0x2fad9'):
            row.update(classification='linked_structure_publication',
                reason='The loop writes node.next from the observed global head before publishing the node by CAS. The dependent memory store must be retried with a fresh head.',
                counterexample='Observe head H1, then another writer publishes H2. Exchanging head with node after storing node.next=H1 loses H2; setting node.next after XCHG exposes an incompletely linked node.')
        else:
            assert not site['backedges_after_call']
            row.update(classification='conditional_assignment_no_local_retry_fold',
                reason='The inspected context performs a conditional installation/replacement/removal, not an unconditional old-value arithmetic or bitwise transform. No single-operation RMW fold is approved. Nonlocal control flow is not exhaustively proved.')
        rows.append(row)
    assert len(rows)==13
    assert sum(bool(x['backedges_after_call']) for x in rows)==3
    result={'call_sites_screened':scan['call_sites'],'compare_exchange_calls_reviewed':13,
            'local_retry_loops_reviewed':3,'approved_new_simple_rmw_folds':0,
            'sites':rows,'installed':False,
            'limits':'Manual review of saved local contexts and their predicates. No exhaustive nonlocal call graph, dynamic imports, or all indirect aliases.'}
    (OUT/'import-call-review.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k!='sites'})

if __name__=='__main__':main()
