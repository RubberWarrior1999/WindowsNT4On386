"""Diagnostic postcommit debits; never equate them with exclusive IRQ/DPC time."""
from v50_common import *
from analyze_timing_v49 import describe
from itertools import product
from collections import defaultdict
import statistics


def journal(meta):
    folder=Path(meta['folder']);raw=(folder/'V49TIME.BIN').read_bytes()
    assert hashlib.sha256(raw).hexdigest()==meta['journal_sha256']
    values=struct.unpack('<131072I',raw)
    assert values[:7]==(0x4900da7a,3456,1,0x4900d00d,1193182,0,386)
    result=[];grid=set()
    for n in range(3456):
        r=values[128+n*24:152+n*24]
        op,pair,length,order,block,variant,count=r[:7]
        grid.add((op,pair,length,order,block,r[16],r[17],r[18]))
        assert count==[64,256,1024][length] and variant==(((block^(block>>1))&1)^order)
        assert r[19]==(128 if r[16] else 32) and r[20]==1
        assert r[9]==([1,-1,7][op]*count)&0xffffffff
        assert r[10]==[count*(count+1)//2,-count*(count+1)//2,7*count*(count-1)//2][op]&0xffffffff
        result.append(dict(id=n+1,op=op,pair=pair,n=count,order=order,block=block,variant=variant,
             priority=r[16],GetThreadTimes=r[17],epoch=r[18],ticks=r[7]+(r[8]<<32),
             Windows_CPU_100ns=r[21]+(r[22]<<32)if r[17]else None))
    assert grid==set(product(range(3),range(3),range(3),range(2),range(8),range(2),range(2),range(2)))
    return raw,result


def main():
    control=read(OUT/'timing-control386-r1-result.json');observed=read(OUT/'timing-observer386-r1-result.json')
    raw_a,a=journal(control);raw_b,b=journal(observed)
    for meta in [control,observed]:
        assert meta['CPU']['family']=='am386dx' and meta['CPU']['hz']==40000000
        assert meta['final_state'][2]==0x43b0d00d and all(int(x,16)==0 for x in meta['bugcheck'])
    assert control['diagnostic_exe_sha256']==observed['diagnostic_exe_sha256']
    folder=Path(observed['folder']);debits={};segments=[]
    assert sha(folder/'debits.jsonl')==observed['debit_ledger_sha256']
    with (folder/'debits.jsonl').open()as stream:
        for line in stream:
            r=json.loads(line)
            assert r['type']=='debit_block' and r['total']==sum(r[k]for k in ['fetch','body','epilogue','unknown'])
            assert r['id']not in debits,'Split phase segments require separate audit'
            debits[r['id']]=r
    assert set(debits)==set(range(1,3457))
    groups=defaultdict(list)
    for row in b:
        debit=debits[row['id']]
        row['debit']=debit
        row['cycles_per_call']=row['ticks']*40000000/1193182/row['n']
        groups[tuple(row[k]for k in ['op','pair','n','order','priority','GetThreadTimes','epoch'])].append(row)
    differences=[]
    for key,members in groups.items():
        members.sort(key=lambda r:r['block'])
        for start in [0,4]:
            four=members[start:start+4]
            def diff(fn):return statistics.mean(fn(r)for r in four if not r['variant'])-statistics.mean(fn(r)for r in four if r['variant'])
            pieces={part:diff(lambda r:r['debit'][part]/r['n'])for part in ['total','fetch','body','epilogue','unknown']}
            differences.append(dict(op=key[0],pair=key[1],n=key[2],order=key[3],priority=key[4],GetThreadTimes=key[5],epoch=key[6],
                  ids=[r['id']for r in four],PIT_elapsed_difference=diff(lambda r:r['cycles_per_call']),
                  dispatch_debit_differences=pieces,invalid_steps=sum(r['debit']['invalid_steps']for r in four)))
    distributions=[]
    for n in [64,256,1024]:
        selected=[r for r in differences if r['pair']in[1,2]and r['n']==n]
        distributions.append(dict(n=n,AA_elapsed=describe([abs(r['PIT_elapsed_difference'])for r in selected]),
              AA_body=describe([abs(r['dispatch_debit_differences']['body'])for r in selected]),
              AA_epilogue=describe([abs(r['dispatch_debit_differences']['epilogue'])for r in selected]),
              AA_unknown=describe([abs(r['dispatch_debit_differences']['unknown'])for r in selected])))
    peaks=sorted((r for r in differences if r['pair']in[1,2]),key=lambda r:abs(r['PIT_elapsed_difference']),reverse=True)[:24]
    emit('debit-diagnostic-analysis.json',dict(passed=True,records_per_cohort=3456,
         journals_byte_identical=raw_a==raw_b,control_journal_sha256=control['journal_sha256'],observed_journal_sha256=observed['journal_sha256'],
         same_guest_diagnostic=True,same_preparation_recipe=True,postprepare_full_media_identity_not_independently_attested=True,
         partition_blocks=len(debits),total_debits=sum(r['total']for r in debits.values()),
         unknown_debits=sum(r['unknown']for r in debits.values()),invalid_steps=sum(r['invalid_steps']for r in debits.values()),
         distributions=distributions,largest_AA_groups=peaks,groups=differences,
         groups_discarded=0,corrected_performance_times=[],
         partition_scope='Fetch / opcode body / remaining interpreter epilogue after actual TSC retirement. These are debit phases, not thread/IRQ/DPC ownership.',
         ISR_service_in_later_kernel_instructions_not_separated=True,
         Windows_accounting_quantization_not_removed=True,logical_state_not_used_as_execution_identity=True,
         historical_v49_peak_attribution_not_transferred=True,
         exclusive_scheduler_IRQ_DPC_certificate=False,one_cycle_precision_gate_passed=False,
         guest_nonmodification_evidence_scope='This program/cohort journal comparison plus scoped host and ROM fixtures; not whole-emulator equivalence'))
    print('Debit diagnostics:',len(debits),'blocks; identical control/observer journal:',raw_a==raw_b,flush=True)
    print('AA peaks',[(r['ids'],round(r['PIT_elapsed_difference'],2),r['dispatch_debit_differences'])for r in peaks[:3]],flush=True)


if __name__=='__main__':main()
