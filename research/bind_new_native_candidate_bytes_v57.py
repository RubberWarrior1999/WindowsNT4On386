"""Exact code hashes in closed paged fixture RAM; no measurement replay."""
from v57_common import *


def main():
    outputs=[]
    for bank,candidate,address in [('AddLarge-pop-PIT','AddLarge-pop/candidate.bin',0x8013e428),
        ('PFN-same-size-PIT','PFN-same-size/candidate.bin',0x801fa080),
        ('AddLarge-same-size-PIT','AddLarge-same-size/candidate.bin',0x8013e428)]:
        expected=(OUT/candidate).read_bytes()
        for kind in ['qualification','measurement']:
            folder=OUT/bank/kind/'r1/reports/rom';result_path=folder/'result.json';result=read(result_path)
            assert result['marker']=='0x57f1d00d'
            plan_path=OUT/bank/kind/'predeclared.json';plan=read(plan_path)
            assert plan['rows'][-1]['variant']==1 and plan['body_hashes'][1]==hashlib.sha256(expected).hexdigest()
            ram=folder/'guest-ram.bin';data=ram.read_bytes();digest=hashlib.sha256(data).hexdigest();assert digest==sha(ram)
            actual=bytearray()
            for va in range(address,address+len(expected)):
                pde=struct.unpack_from('<I',data,0x2000+4*(va>>22))[0];assert pde&1 and not(pde&0x80)
                pte=struct.unpack_from('<I',data,(pde&~4095)+4*((va>>12)&1023))[0];assert pte&1
                actual.append(data[(pte&~4095)+(va&4095)])
            assert bytes(actual)==expected
            outputs.append(dict(bank=bank,kind=kind,candidate=candidate,VA=address,bytes=len(expected),
                exact_resident_candidate_sha256=hashlib.sha256(actual).hexdigest(),RAM_sha256=digest,
                result_sha256=sha(result_path),plan_sha256=sha(plan_path),last_row=plan['rows'][-1],
                stopped_snapshot_flag=result['stopped_snapshot'],atomic_snapshot_not_inferred=True))
    emit('new-native-candidate-resident-byte-bindings.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        closed_cohorts=len(outputs),records=outputs,all_exact_resident_candidate_bytes=True,
        real_recorded_386_page_table_mapping_read_only=True,
        six_unused_staging_bytes_after_compact43_not_PE_bytes_reclaimed=True,
        no_CPU_PIT_OS_or_accepted_query_replay=True,no_admission=True))
    print('Exact new candidate code verified in6closed RAM captures; no measurement replay',flush=True)


if __name__=='__main__':main()
