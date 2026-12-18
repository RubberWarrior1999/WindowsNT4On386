"""Independent final-state oracle and predeclared TF path, actual NT4 user bank."""
from v57_common import *


def addflags(a,b):
    total=a+b;r=total&0xffffffff
    return int(total>0xffffffff)|(int((r&255).bit_count()%2==0)<<2)|(((a^b^r)&16))|(int(r==0)<<6)|(r&0x80000000)>>24|((~(a^b)&(a^r)&0x80000000)>>20)


def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));plan=read(OUT/'prefix-TF-NT4-rearm-predeclared.json');journal=folder/'V57TF3.BIN'
    assert sha(journal)==meta['journal_sha256'];j=struct.unpack('<16384I',journal.read_bytes())
    checks=dict(magic=j[0]==0x57d55a7a,complete=j[2]==0x57d5d00d,no_guest_errors=j[1]==0,all_cases=j[4]==8,
        own_exe=meta['diagnostic_exe_sha256']==plan['exe_sha256'],NT4_context_size=j[6]==204,
        NT4_context_offsets=list(j[16:21])==[0xb8,0xc0,0xc4,0xb0,0xc8],
        runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    rows=[];all_record_ids=[]
    for case in range(8,16):
        h=64+case*64;version=case%2;debug=case//8;seed=plan['seeds'][(case%8)//2];source=j[h+4];sf=j[h+5];begin=j[h+7];end=j[h+19]
        actual=list(j[h+20:h+52]);expected=[0]*32
        for offset,value in {0x44:seed,0x40:seed,0x3c:seed,0x5c:seed,0x60:seed,0x58:seed,0x54:seed,0x70:sf,0x68:0x12345678,0x6c:8,0x64:3,0x74:(seed+4)&0xffffffff}.items():expected[offset//4]=value
        expected_flags=(sf&~0x8d5)|addflags(seed,4)
        expected_out=[0x778899aa,0x66778899,0x55667788,(source-4)&0xffffffff,0x44556677,0x33445566,0,(seed+4)&0xffffffff,expected_flags]
        events=[list(j[1280+n*16:1296+n*16])for n in range(begin,min(end,900))];pcs=[r[3]for r in events];border=[r for r in events if r[15]==1]
        bodypcs=[r[3]for r in events if r[15]!=1]
        cs=dict(identity=list(j[h:h+4])==[case,version,seed,debug],source_nonzero=bool(source),synthetic_context=actual==expected,
            source_preserved=list(j[h+52:h+61])==[seed]*8+[sf],all_GPR_saved_FLAGS=list(j[h+8:h+17])==expected_out,
            steps=j[h+6]==end-begin,record_bounds=0<=begin<=end<=900,TF_cleared_at_return=not(j[h+16]&0x100))
        if debug:
            repPC=38 if version==0 else 36;repN=32 if version==0 else 21;rep=[r for r in events if r[3]==repPC];ready=[r for r in events if r[3]==125]
            cs.update(mode=j[h+17]==2,ready_snapshot=j[h+18]==1,TF_path=bodypcs==plan['private_units'][version]['expected_TF_PC_trace'],
                optional_border=len(border)<=1 and all(r[3]==0xfffffffe for r in border),
                genuine_user_single_step=all(r[0]==case and r[1]==version and r[2]==0x80000004 and r[13]&3==3 and r[14]&3==3 for r in events),
                REP_iteration_states=len(rep)==repN and all(r[5]==0 and r[6]==repN-i and r[9]==source-196 and r[10]==source-24 and r[12]==source-168+4*i for i,r in enumerate(rep)),
                ready_registers=len(ready)==1 and ready[0][5:13]==[(seed+4)&0xffffffff,0,0x33445566,(j[5]+18-0xf2c52)&0xffffffff,source-196,source-24,source,source-168],
                ready_FLAGS=len(ready)==1 and ready[0][4]&0xfd5==expected_flags&0xfd5,
                rearm_count=j[h+61]==j[h+6]-1,arrived_TF_cleared=j[h+62]==0,ready_resume_FLAGS=j[h+63]&0xfd5==(expected_flags|0x100)&0xfd5,
                one_done=sum(r[15]==2 for r in events)==1)
        else:cs.update(no_debug_events=not events and j[h+6]==0,mode=j[h+17]==0,normal_snapshot=j[h+18]==0)
        all_record_ids.extend(range(begin,end));rows.append(dict(case=case,version=version,debug=bool(debug),seed=seed,source=source,source_FLAGS=sf,
            checks=cs,passed=all(cs.values()),event_count=len(events),PC_trace=pcs,context_words=actual,actual_output=list(j[h+8:h+17]),expected_output=expected_out))
    checks['case_checks']=all(r['passed']for r in rows);checks['record_partition']=all_record_ids==list(range(j[3]))
    pairs=[]
    controls=read(OUT/'prefix-TF386-r1-analysis.json');checks['prior_normal_controls']=all(r['passed']for r in controls['cases']if not r['debug'])
    for debug in [1]:
        for n in range(4):
            a,b=rows[n*2:n*2+2]
            pairs.append(dict(debug=bool(debug),seed=a['seed'],reference_events=a['event_count'],candidate_events=b['event_count'],
                same_synthetic_context=a['context_words']==b['context_words'],same_final_output=a['actual_output']==b['actual_output'],
                different_debug_trace=bool(debug)and a['PC_trace']!=b['PC_trace']))
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),cases=rows,pairs=pairs,
        journal_sha256=sha(journal),protocol_sha256=sha(OUT/'prefix-TF-NT4-rearm-predeclared.json'),analyzer_sha256=sha(Path(__file__)),
        full_trace_persisted_in_journal=True,actual_NT4_user_exception_dispatch_and_resume=True,CPL3_own_code_stack_only=True,
        kernel_candidate_loaded=False,CPL0_KD_NMI_full_helper_or_system_admission_certificate=False,
        expected_trace_not_relaxed_after_execution=True,model386_not_physical_silicon=True,no_timing_claim=True,prior_normal_controls_reused_sha256=sha(OUT/'prefix-TF386-r1-analysis.json')))
    print('Actual NT4 owned TF-prefix bank',all(checks.values()),'events',j[3],'failed',[(r['case'],[k for k,v in r['checks'].items()if not v])for r in rows if not r['passed']],flush=True)


if __name__=='__main__':main(sys.argv[1])
