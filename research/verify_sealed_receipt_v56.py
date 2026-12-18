"""Read-only verification of the completed receipt, no guest/proof replay.

Default checks the current files. --continuity-snapshots permits only the three
explicit root continuity documents to resolve to their final-checkpoint CAS bytes;
reports those current-file differences and never overwrites anything.
"""
from pathlib import Path
import argparse,hashlib,json


def digest(path):
    with path.open('rb')as f:return hashlib.file_digest(f,'sha256').hexdigest()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--continuity-snapshots',action='store_true')
    args=parser.parse_args();root=Path(__file__).resolve().parent;out=root/'performance-v56'
    receipt=out/'FINAL-RECEIPT-20261210.json';sidecar=out/'FINAL-RECEIPT-20261210.sha256.txt'
    expected=sidecar.read_text().split()[0];assert digest(receipt)==expected
    data=json.loads(receipt.read_text(encoding='utf-8'));latest=data['final_checkpoint']
    cp=root/latest['checkpoint'];assert digest(cp)==latest['sha256'];snapshot=json.loads(cp.read_text(encoding='utf-8'))
    assert snapshot['timebox_checkpoint_is_final']and data['session']['status']=='COMPLETE_TIMEBOX'
    bypath={r['path']:r for r in snapshot['artifacts']};cache={};failed=[];archived=[]
    for row in data['artifacts']:
        path=root/row['path'];key=str(path)
        if key not in cache:cache[key]=digest(path)if path.is_file()else None
        if cache[key]==row['sha256']:continue
        if args.continuity_snapshots and row['path']in['AGENTS.md','CURRENT-STATE.md','INTERRUPTIONS.md']:
            saved=bypath[row['path']];assert saved['sha256']==row['sha256'];blob=root/saved['stored_content']
            if digest(blob)==row['sha256']:archived.append(row['path']);continue
        failed.append(row['path'])
    for row in snapshot['artifacts']:assert digest(root/row['stored_content'])==row['sha256']
    result=dict(receipt_sha256=expected,receipt_and_final_checkpoint_consistent=True,
        artifact_rows=len(data['artifacts']),current_file_mismatches=failed,
        explicitly_archived_continuity_documents=archived,passed=not failed,
        current_continuity_identical=not archived,
        WORK_raw_images_not_rechecked_by_this_command=True,
        CPU_PIT_Windows_and_solver_tests_not_replayed=True,files_changed=0)
    print(json.dumps(result,indent=2));raise SystemExit(0 if not failed else 1)


if __name__=='__main__':main()
