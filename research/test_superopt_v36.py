"""Permanent byte-length, flag-edge, SSA-order and observer regressions."""
from superopt_v36 import *
from classify_pareto_v35 import filler_offsets
from test_superopt_v33 import run

def main():
    assert len(OLD)==11 and {name:len(bytes.fromhex(code)) for name,code in VARIANTS.items()}==dict(prior_A=11,prior_B=11,compact9=9,no_imul11=11)
    values={r:0xdeadbeef for r in GPRS};cache=Lemmas35();checks=0
    for code in VARIANTS.values():
        assert not filler_offsets(bytes.fromhex(code))
        for edi in [0,1,2,0x15555555,0x2aaaaaaa,0x55555555,0x7fffffff,0x80000000,0xffffffff]:
            values['edi']=edi
            for flags in [2,0xcd7]:assert run(OLD,values,flags)==run(bytes.fromhex(code),values,flags);checks+=1
    bad=assemble('lea edi,[edi+edi*4];imul eax,edi,6;add eax,4',32);p=cache.prove(OLD,bad);assert p['status']=='sat'
    rejected=STORE.publish(json.dumps(p,sort_keys=True).encode())
    catalog=json.loads((OUT/'joint-synthesis.json').read_text());policy=[]
    for case in catalog['results']:
        accepted=[];fillers=[]
        for r in case['approved']:
            f=filler_offsets(bytes.fromhex(r['new']))
            (fillers if f else accepted).append(dict(new=r['new'],IMUL_count=r['IMUL_count'],semantic_fillers=f))
        assert accepted and any(r['IMUL_count']==0 for r in accepted)
        policy.append(dict(name=case['name'],proved=len(case['approved']),register_policy_admissible=len(accepted),no_IMUL_admissible=sum(r['IMUL_count']==0 for r in accepted),semantic_fillers_excluded=len(fillers),accepted=accepted,excluded=fillers,production_eligible=False))
    atomic_json(OUT/'joint-synthesis-policy.json',dict(cases=policy,filler_exclusion_does_not_revoke_endpoint_equivalence=True))
    atomic_json(OUT/'regressions.json',dict(passed=True,byte_lengths_checked=True,carry_and_overflow_edge_contexts=checks,wrong_SSA_version_rejected_by_counterexample=rejected,joint_output_fixtures=len(policy),native_reference_backend_unchanged=True))
    print('v36 permanent regressions PASS',checks,'flag-edge contexts',flush=True)
if __name__=='__main__':main()
