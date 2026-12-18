"""Stream real instruction events; keep synthetic windows in a separate result."""
from v50_common import *
from collections import Counter


def arithmetic_flags(a,b,subtract=False):
    a&=0xffffffff;b&=0xffffffff;r=(a-b if subtract else a+b)&0xffffffff
    cf=a<b if subtract else a+b>0xffffffff
    af=((a^b^r)&16)!=0
    of=(((a^b)&(a^r)) if subtract else (~(a^b)&(a^r)))&0x80000000!=0
    return int(cf)|(4 if (r&255).bit_count()%2==0 else 0)|(16 if af else 0)|(64 if r==0 else 0)|(128 if r&0x80000000 else 0)|(2048 if of else 0)


def main():
    meta=read(OUT/'multiply-S3-profile386-r1-result.json');folder=Path(meta['folder'])
    data=(folder/'V50MUL.BIN').read_bytes()
    assert hashlib.sha256(data).hexdigest()==meta['journal_sha256']
    words=struct.unpack('<8192I',data)
    assert words[:6]==(0x5003da7a,96,0,0x5003d00d,4,12)
    records=[list(words[64+i*16:80+i*16])for i in range(96)]
    seeds=[0,1,2,7,15,0x7fff,0xffff,0x7fffffff,0x80000000,0xffffffff,0x13579bdf,0x2468ace0]
    for n in range(0,96,2):
        old,new=records[n:n+2];case,seed=old[:2];s=seeds[seed]
        assert old[2]==0 and new[2]==1 and old[3]==new[3]==s
        assert old[5:14]==new[5:14] and old[14:16]==new[14:16]
        initial=[s,(s&0xffff)|0xa5a50000,(s+0x2468ace0)&0xffffffff,0x89abcdef,old[4],0x5a5a5a5a,s,s]
        expect=list(initial)
        if case==0:
            expect[0]=(40*s+s)&0xffffffff;expect[2]=s;flags=arithmetic_flags(s,expect[0],True)
        elif case==1:
            product=(s*0x7fffffff)&0xffffffff
            expect[0]=(2*((product+initial[1])&0xffffffff)+4)&0xffffffff
            flags=arithmetic_flags(product,initial[1])
        elif case==2:
            expect[0]=(3*s)&0xffffffff;expect[6]=(s+initial[2])&0xffffffff;flags=arithmetic_flags(s,initial[2])
        else:
            assert case==3
            expect[1]=(initial[1]&0xffff0000)|((initial[1]*5)&0xffff)
            expect[0]=(initial[2]*2)&0xffffffff;expect[7]=(s-expect[0])&0xffffffff
            flags=arithmetic_flags(expect[7],initial[3],True)
        assert old[5:13]==expect,(case,seed,old[5:13],expect)
        assert old[13]&0x8d5==flags,(case,seed,hex(old[13]),hex(flags))
    targets=read(OUT/'multiply-profile-targets.json')['targets']
    counters=[Counter()for _ in targets];processes=[Counter()for _ in targets]
    elapsed=[Counter()for _ in targets];overflow_counts=[0]*len(targets);unknown_identity=0;events=0
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    multiplier=[]
    for target in targets:
        i=next(md.disasm(bytes.fromhex(target['bytes']),target['pc']))
        assert i.mnemonic=='imul'
        multiplier.append(i.operands[-1].imm)
    assert sha(meta['trace'])==meta['trace_sha256']
    with Path(meta['trace']).open(encoding='utf-8')as stream:
        for line_number,line in enumerate(stream,1):
            event=json.loads(line)
            assert event['type']=='event'
            i=event['id'];target=targets[i];width=target['width'];reg=target['reg'];mask=(1<<width)-1
            assert event['pc']==target['pc'] and not event['fault'] and event['sequential']==1
            value=event['before'][reg]&mask
            signed=value if value<(1<<(width-1))else value-(1<<width)
            product=signed*multiplier[i];want=product&mask
            assert event['after_regs'][reg]==(event['before'][reg]&~mask)|want
            assert all(a==b for j,(a,b)in enumerate(zip(event['before'],event['after_regs']))if j!=reg)
            overflow=not -(1<<(width-1))<=product<(1<<(width-1))
            assert event['flags_after']&0x801==(0x801 if overflow else 0)
            counters[i][value]+=1;processes[i][tuple(event['identity'][1:3]+event['identity'][4:6])]+=1
            elapsed[i][event['body']]+=1;overflow_counts[i]+=overflow;events+=1
            unknown_identity+=event['identity'][-1]!=1
    assert events<100000,'Observer cap reached: frequency cannot be treated as complete'
    real=[]
    for i,target in enumerate(targets):
        histogram=counters[i]
        real.append(dict(module=target['module'],rva=target['rva'],window_rva=target.get('window_rva'),width=target['width'],
             events=sum(histogram.values()),input_histogram=dict(sorted(histogram.items())),
             process_generations=[dict(identity=list(key),events=count)for key,count in processes[i].items()],
             interpreter_body_debit_histogram=dict(elapsed[i]),CF_OF_results_verified=sum(histogram.values()),
             PF_AF_ZF_SF_after_IMUL_not_certified=True,overflow_events=overflow_counts[i],
             negative_operands=sum(count for value,count in histogram.items()if value&(1<<(target['width']-1))),
             large_unsigned_operands=sum(count for value,count in histogram.items()if value>32767)))
    emit('multiply-profile-analysis.json',dict(passed=True,synthetic_cases=96,
         synthetic_inputs=seeds,synthetic_window_pairs=48,synthetic_all_8_GPR_and_six_final_arithmetic_flags_verified=True,
         synthetic_flags_capture='PUSHFD image; not certification of live RF/VM or debugger behavior',
         same_synthetic_execution_address=True,synthetic_domains_not_Windows_frequencies=True,
         real_instruction_events=events,real=real,trace_bytes=Path(meta['trace']).stat().st_size,
         trace_sha256=meta['trace_sha256'],streamed_incrementally=True,unknown_identity_events=unknown_identity,
         preferred_bytes_checked_by_observer=True,full_image_or_MM_epochs_at_each_event_closed=False,
         historical_GDI80_COMDLG18_not_recounted=True,
         all_four_real_windows_observed=all(r['events']for r in real),
         raw_SEH_debug_or_all_code_observers_closed=False,installed_candidates=0))
    emit('AddRef-capture-scope.json',dict(analysis_sha256=sha(OUT/'AddRef-component-analysis.json'),
         equality_refers_to='Captured PUSHFD EFLAGS images and eight GPRs in the owned-memory fixture',
         live_RF_VM_and_arbitrary_TF_contexts_certified=False,full_raw_SEH_certified=False))
    print('v50 multiply PASS: 96 synthetic states, 48 pairs; independent arithmetic/flags checks')
    print('Real Windows IMUL events:',[(r['module'],r['events'],r['negative_operands'])for r in real],flush=True)


if __name__=='__main__':main()
