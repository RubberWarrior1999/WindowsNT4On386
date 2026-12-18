from v58_common import *

def addflags(a,b):
    total=a+b;r=total&0xffffffff
    return int(total>0xffffffff)|(int((r&255).bit_count()%2==0)<<2)|((a^b^r)&16)|(int(r==0)<<6)|((r&0x80000000)>>24)|((~(a^b)&(a^r)&0x80000000)>>20)

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));plan=read(OUT/'ENTER-TF-NT4-predeclared.json');journal=folder/plan['journal']
    assert sha(journal)==meta['journal_sha256'];j=struct.unpack('<16384I',journal.read_bytes());cpu=meta['CPU']
    checks=dict(magic=j[0]==0x58d55a7a,complete=j[2]==0x58d5d00d,no_guest_errors=j[1]==0,all_cases=j[4]==8,
        own_exe=meta['diagnostic_exe_sha256']==plan['exe_sha256'],NT4_context_size=j[6]==204,
        NT4_context_offsets=list(j[16:21])==[0xb8,0xc0,0xc4,0xb0,0xc8],runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d,
        CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0)
    rows=[];all_ids=[]
    for case in plan['expected_case_ids']:
        h=64+case*64;version=1;debug=case//8;seed=plan['seeds'][(case%8)//2];source=j[h+4];sf=j[h+5];begin=j[h+7];end=j[h+19]
        actual=list(j[h+20:h+52]);expected=[0]*32
        for offset,value in {0x44:seed,0x40:seed,0x3c:seed,0x5c:seed,0x60:seed,0x58:seed,0x54:seed,0x70:sf,0x68:0x12345678,0x6c:8,0x64:3,0x74:(seed+4)&0xffffffff}.items():expected[offset//4]=value
        ef=(sf&~0x8d5)|addflags(seed,4);expected_out=[0x778899aa,0x66778899,0x55667788,(source-4)&0xffffffff,0x44556677,0x33445566,0,(seed+4)&0xffffffff,ef]
        events=[list(j[1280+n*16:1296+n*16])for n in range(begin,min(end,900))];pcs=[r[3]for r in events];border=[r for r in events if r[15]==1];body=[r[3]for r in events if r[15]!=1]
        cs=dict(identity=list(j[h:h+4])==[case,version,seed,debug],source_nonzero=bool(source),synthetic_context=actual==expected,
            source_preserved=list(j[h+52:h+61])==[seed]*8+[sf],all_GPR_saved_FLAGS=list(j[h+8:h+17])==expected_out,
            steps=j[h+6]==end-begin,record_bounds=0<=begin<=end<=900,TF_cleared_at_return=not(j[h+16]&0x100))
        if debug:
            rep=[r for r in events if r[3]==plan['REP_offset']];ready=[r for r in events if r[3]==125];n=plan['REP_count']
            cs.update(mode=j[h+17]==2,ready_snapshot=j[h+18]==1,TF_path=body==plan['private_units'][1]['expected_TF_PC_trace'],
                optional_border=len(border)<=1 and all(r[3]==0xfffffffe for r in border),
                genuine_user_single_step=all(r[0]==case and r[1]==version and r[2]==0x80000004 and r[13]&3==3 and r[14]&3==3 for r in events),
                REP_iteration_states=len(rep)==n and all(r[5]==0 and r[6]==n-i and r[9]==source-196 and r[10]==source-24 and r[12]==source-168+4*i for i,r in enumerate(rep)),
                ready_registers=len(ready)==1 and ready[0][5:13]==[(seed+4)&0xffffffff,0,0x33445566,(j[5]+18-0xf2c52)&0xffffffff,source-196,source-24,source,source-168],
                ready_FLAGS=len(ready)==1 and ready[0][4]&0xfd5==ef&0xfd5,rearm_count=j[h+61]==j[h+6]-1,
                arrived_TF_cleared=j[h+62]==0,ready_resume_FLAGS=j[h+63]&0xfd5==(ef|0x100)&0xfd5,one_done=sum(r[15]==2 for r in events)==1)
        else:cs.update(no_debug_events=not events and j[h+6]==0,mode=j[h+17]==0,normal_snapshot=j[h+18]==0)
        all_ids.extend(range(begin,end));rows.append(dict(case=case,version=version,debug=bool(debug),seed=seed,source=source,source_FLAGS=sf,checks=cs,passed=all(cs.values()),event_count=len(events),PC_trace=pcs))
    checks.update(case_checks=all(r['passed']for r in rows),record_partition=all_ids==list(range(j[3])))
    normal_path=PARENT/'prefix-TF386-r1-analysis.json';tf_path=PARENT/'prefix-TF386-r2-analysis.json'
    checks['reference_hashes']=sha(normal_path)==plan['reference_normal_reused_sha256']and sha(tf_path)==plan['reference_TF_reused_sha256']
    reference=[c for c in read(tf_path)['cases']if c['version']==0]
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),cases=rows,journal_sha256=sha(journal),
        protocol_sha256=sha(OUT/'ENTER-TF-NT4-predeclared.json'),analyzer_sha256=sha(Path(__file__)),total_events=j[3],
        original_reference_TF_events=[c['event_count']for c in reference],new_candidate_TF_events=[c['event_count']for c in rows if c['debug']],
        reference_cases_reused_without_replay=True,expected_trace_not_relaxed_after_execution=True,
        actual_NT4_user_exception_dispatch_and_resume=True,CPL3_own_code_stack_only=True,kernel_candidate_loaded=False,
        CPL0_KD_NMI_full_helper_or_system_admission_certificate=False,model386_not_physical_silicon=True,no_timing_claim=True))
    print('ENTER20 actual NT4 CPL3 prefix',all(checks.values()),'events',j[3],'failed',[(r['case'],[k for k,v in r['checks'].items()if not v])for r in rows if not r['passed']],flush=True)

if __name__=='__main__':main(sys.argv[1])
