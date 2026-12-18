"""Authenticate the adopted profile through sealed receipts, without changing it."""
from v56_common import *


def main():
    r54=ROOT/'performance-v54/DDRAW-CONTINUATION-20261209-RECEIPT.json'
    assert sha(r54)=='1817e52213929bae31cc7657ea678c4463acec01e8c1168e93750d70504d3b2b'
    r53=ROOT/'performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json'
    assert sha(r53)==read(r54)['parent_receipt_sha256']
    rows=[]
    for r in read(r53)['artifacts']:
        if Path(r['path']).name not in['contract-adoption.json','contract-decision.json','PROPUESTA-CONTRATO-PERFORMANCE-ES.md']:continue
        p=ROOT/r['path'];assert sha(p)==r['sha256'];rows.append(dict(path=r['path'],sha256=r['sha256'],unchanged_from_sealed_v53=True))
    assert len(rows)==3
    adoption=read(ROOT/'performance-v53/contract-adoption.json')
    assert adoption['status']=='AUTHORIZED_SEPARATE_EXPERIMENTAL_PROFILE'and adoption['Strict_unchanged']and not adoption['automatic_candidate_approval']
    assert sha(ROOT/'performance-v53/PROPUESTA-CONTRATO-PERFORMANCE-ES.md')==adoption['proposal_sha256']
    emit('profile-contract-continuity.json',dict(time_UTC=utcnow(),protected_v54_receipt_sha256=sha(r54),protected_parent_v53_receipt_sha256=sha(r53),files=rows,
        profile='Performance-R53',authorization_record_controls_historical_draft_header=True,
        no_new_authorization_needed_for_existing_adopted_profile=True,no_contract_change_or_new_exemption=True,
        Strict_and_previous_Performance_unchanged=True,per_candidate_admission_not_automatic=True,
        new_PFN_NMI_residual_not_silently_added_to_representation_set=True,
        necessary_debug_exception_recovery_consumers_UNKNOWN_blocks_admission=True,
        no_VM_access_proof_or_functional_test_replay=True))
    print('Profile continuity:sealed v54->v53 chain;3 contract files unchanged, adoptedR53 valid, no per-candidate waiver',flush=True)


if __name__=='__main__':main()
