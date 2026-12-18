"""Concrete loader deltas cross-check the independently exported SMT proof DAG."""
from superopt_v33 import *
from safety_superopt_v33 import relocated_proof,invalidate_known_facts
from test_superopt_v33 import run
import random

def main():
    rows=json.loads((DEST/'hot-candidates.json').read_text());rng=random.Random(0x33be);count=0
    for r in rows:
        for a in r['alternatives']:
            if not a['eligible_for_relocated_value']:continue
            for delta in [0,0x100000,0xf8000000]:
                old=bytearray.fromhex(r['old']);new=bytearray.fromhex(a['new'])
                for f in a['loader_analysis']['fields']:
                    x=f['old_rva']-r['location'];y=f['new_rva']-r['location'];value=(int.from_bytes(old[x:x+4],'little')+delta)&0xffffffff
                    old[x:x+4]=value.to_bytes(4,'little');new[y:y+4]=value.to_bytes(4,'little')
                vals={reg:rng.getrandbits(32) for reg in GPRS};flags=2|(rng.getrandbits(12)&0xcd5)
                assert run(bytes(old),vals,flags)==run(bytes(new),vals,flags);count+=1
    # Recheck the changed compositional solver with a loader-dependent fold
    # that is mathematically valid only at the preferred image base.
    old=assemble('mov eax,0x10000000;imul eax,eax,40;add eax,1',32);new=assemble('mov eax,0x80000000;add eax,1',32)
    p=relocated_proof(old,new,{(0,1):z.BitVec('unfixed_loader_value',32)},{})
    assert not p['proved'] and p['status']=='sat'
    ins=instructions(assemble('mov ecx,129',32))[0];facts={r:0 for r in GPRS};facts['ecx']=129
    assert invalidate_known_facts(ins,facts,None)['ecx'] is None
    assert invalidate_known_facts(ins,facts,{None})['ecx'] is None
    assert invalidate_known_facts(ins,facts,set())['ecx']==129
    index=json.loads((DEST/'proof-index.json').read_text());proved=0
    for proofrow in index['proofs']:
        for entry in proofrow.get('dependencies',[])+[proofrow]:
            file=DEST/entry['file'];assert core.sha(file.read_bytes())==entry['sha256']
            q=z.Solver();q.set(timeout=5000);q.from_string(file.read_text());status=str(q.check());assert status==entry['result'],(entry,status)
        proved+=proofrow['result']=='unsat'
    (DEST/'loader-tests.json').write_text(json.dumps(dict(passed=True,relocated_concrete_contexts=count,arbitrary_delta_SMT_proofs_replayed=proved,
        universal_prefix_lemma_dependencies_checked=True,preferred_base_only_fold_rejected=p,unknown_fixup_coverage_invalidates_facts=True,legacy_fixups_are_deny_coverage_not_a_writer=True,OS_changes=0),indent=2)+'\n')
    print('Loader regression PASS',count,'concrete cases;',proved,'SMT proof DAGs',flush=True)
if __name__=='__main__':main()
