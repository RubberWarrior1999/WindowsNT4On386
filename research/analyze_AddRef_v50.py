"""Check the corrected owned-memory component; retain the rejected r1 harness."""
from v50_common import *
from analyze_timing_v49 import describe
import statistics


def main():
    meta=read(OUT/'AddRef-component386-r2-result.json');folder=Path(meta['folder'])
    data=(folder/'V50REF.BIN').read_bytes()
    assert hashlib.sha256(data).hexdigest()==meta['journal_sha256']
    j=struct.unpack('<16384I',data)
    assert j[:6]==(0x5002da7a,34,0,0x5002d00d,1193182,0)
    rows=[list(j[64+i*16:80+i*16])for i in range(j[1])]
    normal=[r for r in rows if r[0]==1];threads=[r for r in rows if r[0]==2];timing=[r for r in rows if r[0]==3]
    assert len(normal)==16 and len(threads)==2 and len(timing)==16
    pairs=[]
    for n in range(0,16,2):
        a,b=normal[n:n+2]
        assert [a[1],b[1]]==[0,1] and a[2]==b[2]
        expected=(a[2]+1)&0xffffffff
        for r in [a,b]:
            assert r[3]==r[7]==expected and r[8]==r[4]+12 and r[11]==r[5]
            assert r[9]==0x24681357 and r[10]==0x13572468 and r[12]==0x12345678
            assert r[13]==0x31415926 and r[14]==0x27182818
        assert a[7:16]==b[7:16]
        pairs.append(dict(seed=a[2],memory_after=expected,all_8_GPR_and_EFLAGS_equal=True,old_EFLAGS=a[15],new_EFLAGS=b[15]))
    for r in threads:
        assert 0<=r[2]<4 and r[3:8]==[1,0,4,512,1]
    assert meta['CPU']['family']=='am386dx' and meta['CPU']['hz']==40000000
    grouped={arm:[]for arm in [0,1]}
    for r in timing:
        assert r[1]==((r[2]^(r[2]>>1))&1)
        assert r[5:8]==[257,33152,256]
        grouped[r[1]].append((r[3]+(r[4]<<32))*40000000/1193182/256)
    gains=[]
    for n in range(0,16,4):
        group=timing[n:n+4]
        values=[[((r[3]+(r[4]<<32))*40000000/1193182/256)for r in group if r[1]==arm]for arm in [0,1]]
        gains.append(statistics.mean(values[0])-statistics.mean(values[1]))
    prior=struct.unpack('<16384I',(OUT/'AddRef-component386-r1/V50REF.BIN').read_bytes())
    assert prior[2]==2
    emit('AddRef-component-analysis.json',dict(passed=True,cohort='AddRef-component386-r2',journal_sha256=meta['journal_sha256'],
         seed_pairs=pairs,normal_cases=16,concurrency_records=[r[:8]for r in threads],
         worker_AddRef_calls=4096,each_arm_four_workers=True,anchor_reference_retained_until_join=True,
         mapped_private_allocation_only=True,real_SHELL32_constructor_or_full_Release_not_exercised=True,
         timing=dict(old=describe(grouped[0]),native=describe(grouped[1]),ABBA_group_differences=gains,
                     median_difference=statistics.median(grouped[0])-statistics.median(grouped[1]),
                     same_compiled_caller=True,same_executable_address=False,AA_control_present=False,
                     exclusive_CPU_time=False,emulated_cycles=True),
         r1_harness_errors_preserved=2,r1_reclassified_as_pass=False,
         WaitAll_reference='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects',
         raw_SEH_debug_or_code_observers_certified=False,installed_system_candidate=False,full_admission=False))
    print('AddRef r2 PASS:',len(normal),'normal cases, 8 full register/EFLAGS pairs, 4096 concurrent AddRef calls')
    print('Private two-address timing signal:',statistics.median(grouped[0])-statistics.median(grouped[1]),'model cycles; no exact-cost or system certificate')


if __name__=='__main__':main()
