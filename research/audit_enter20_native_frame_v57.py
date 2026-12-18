"""Read a closed cohort's native RAM; first hash, no atomic snapshot assumption."""
from v57_common import *

def main():
    outputs=[]
    for kind in ['qualification','measurement']:
        folder=OUT/'context-enter20-PIT'/kind/'r1/reports/rom';r=read(folder/'result.json');ram=folder/'guest-ram.bin'
        assert r['marker']=='0x57f1d00d';data=ram.read_bytes();digest=hashlib.sha256(data).hexdigest();assert sha(ram)==digest
        plan=read(OUT/'context-enter20-PIT'/kind/'predeclared.json');last=plan['rows'][-1];seed=last['seed'];assert last['variant']==1
        def readva(a,n):
            result=bytearray()
            for v in range(a,a+n):
                pde=struct.unpack_from('<I',data,0x2000+(v>>22)*4)[0];assert pde&1 and not(pde&0x80)
                pte=struct.unpack_from('<I',data,(pde&~4095)+((v>>12)&1023)*4)[0];assert pte&1
                result.append(data[(pte&~4095)+(v&4095)])
            return bytes(result)
        source=[seed]*8+[0x202];expected=bytearray(128)
        for dst,src in [(0x44,7),(0x40,6),(0x3c,5),(0x5c,4),(0x60,2),(0x58,1),(0x54,0),(0x70,8)]:struct.pack_into('<I',expected,dst,source[src])
        for dst,value in [(0x68,0x801f7699),(0x6c,8),(0x64,3),(0x74,(seed+4)&0xffffffff)]:struct.pack_into('<I',expected,dst,value)
        observed=readva(0x90000758,128);saved=readva(0x90000800,36);body=readva(0x801f2c40,529)
        checks=dict(whole128_context=observed==bytes(expected),whole36_source_unchanged=saved==struct.pack('<9I',*source),
            current_candidate_bytes=hashlib.sha256(body).hexdigest()==plan['body_hashes'][1],all32_dwords_checked=True)
        assert all(checks.values())
        outputs.append(dict(cohort=kind,checks=checks,last_row=last,local_context_VA=0x90000758,source_context_VA=0x90000800,
            RAM_sha256=digest,RAM_first_hash_recorded_now=True,stopped_snapshot_flag=r['stopped_snapshot'],atomic_snapshot_not_assumed=True,source_result_sha256=sha(folder/'result.json'),candidate_resident_sha256=hashlib.sha256(body).hexdigest(),observed_context=observed.hex(),expected_context=expected.hex(),source_context=saved.hex()))
    emit('context-enter20/native-final-frame-audit.json',dict(time_UTC=utcnow(),cohorts=outputs,passed=True,
        whole_candidate_context_and_saved_source_checked_after_actual_386_pagewalk=True,
        final_candidate_state_only_not_per_row_reference_RAM_dump=True,
        old384samples_not_replayed=True,no_OS_or_debug_exception_NMI_or_external_MM_certificate=True))
    print('Zero20 closed native RAM:first hashes recorded;both cohorts final128B context/36B source/exact529B resident candidate pass; no timing replay',flush=True)

if __name__=='__main__':main()
