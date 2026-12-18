"""Three coherent guard-frontier cases; do not replay the16 prior accepted cases."""
from v58_common import *
from MDL_owner_key_v58 import owner_key
from copy import deepcopy

def main():
    raw=[0x80010000,6,0x80020000,3,2,2,4,0x80020000,3,2,100,0,200,0,2,4]
    key=[raw[0],raw[7],raw[5],raw[6],raw[10],raw[11],raw[12],raw[13],1]
    initial=dict(cpl=3,identity=list(key),owner_identity58=dict(schema='NT4-owner-58',reason=0,read_mask=0xffff,identity=list(key),raw=list(raw),APC_process=raw[2],APC_PID=raw[4],legacy_relation=1))
    cases=[]
    for kind in ['legacy_conflict','zero_owner_birth','thread_before_owner']:
        e=deepcopy(initial)
        if kind=='legacy_conflict':e['identity'][1]=0x80030000;e['owner_identity58']['legacy_relation']=0;expected='qualified_legacy_owner_conflict'
        else:
            e['identity']=[0]*9;e['owner_identity58']['legacy_relation']=2
            raw_index,key_index,value=(10,4,0)if kind=='zero_owner_birth'else(12,6,50)
            e['owner_identity58']['raw'][raw_index]=value;e['owner_identity58']['identity'][key_index]=value;expected='malformed_birth_gates'
        result,reason=owner_key(e);assert result is None and reason==expected,(kind,reason)
        cases.append(dict(kind=kind,reason=reason,passed=True))
    emit('MDL-owner/key-coherent-gate-supplement.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),key_source_sha256=sha(ROOT/'MDL_owner_key_v58.py'),
        prior_qualification_sha256=sha(OUT/'MDL-owner/key-qualification.json'),cases=cases,passed=True,
        why_new_cases='Prior fixture shared the same list for legacy/new keys; its labeled conflict case was rejected earlier by provenance. These new independent-list cases reach the actual conflict/birth guards with coherent new raw/key fields.',
        accepted16cases_not_replayed=True,no_parser_or_legacy_identity_acceptance_relaxed=True))
    print('Owner key3coherent frontier cases pass; prior16cases preserved without replay',flush=True)

if __name__=='__main__':main()
