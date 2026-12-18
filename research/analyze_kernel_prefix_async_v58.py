"""Functional original-NT4 CPL0 own-prefix oracle, never step-count identity."""
from v58_common import *
from analyze_ENTER_TF_NT4_v58 import addflags


def main(name,mode):
    mode=int(mode);plan=read(OUT/'kernel-prefix-probe-async-r1/predeclared.json');spec=next(r for r in plan['records']if r['mode']==mode)
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));journal=folder/spec['journal']
    assert sha(journal)==meta['journal_sha256'];raw=journal.read_bytes();assert len(raw)==spec['journal_bytes']
    allwords=struct.unpack('<16448I',raw);loader=allwords[:64];j=allwords[64:];cpu=meta['CPU']
    driver=ROOT/spec['driver'];assert sha(driver)==spec['driver_sha256']
    image=pe(driver.read_bytes());module_base=(j[5]-spec['entry_RVA'])&0xffffffff
    checks=dict(loader_magic=loader[0]==0x58c15a7a,loader_finished=loader[2]==0x58c1d00d,
        loader_no_errors=loader[1]==0,mode=loader[3]==j[7]==mode,kernel_file_size=loader[15]==65536,
        failed_initialization_unloaded=loader[10]==0 and loader[12]==1 and loader[13]==1,
        own_service_deleted=loader[16]==1,kernel_magic=j[0]==0x58c05a7a,kernel_finished=j[2]==0x58c0d00d,
        kernel_no_errors=j[1]==0,case_count=j[4]==6,NT4_CONTEXT204=j[6]==204,
        own_SEH_restored=j[20]==j[23]and bool(j[21]),driver_loaded_kernel_address=module_base>=0x80000000 and j[5]>=0x80000000,
        own_exe=meta['diagnostic_exe_sha256']==spec['loader_sha256'],
        runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d,
        CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0)
    actual_path=bytes(raw[:256])[128:256].split(b'\0',1)[0].decode('ascii',errors='replace')
    checks.update(system_directory_resolved=0<loader[24]<=220,owned_driver_file_exists=loader[25]!=0xffffffff,driver_path_basename=actual_path.upper().endswith('\\V58KA'+str(mode)+'.SYS'))
    cases=[];partition=[]
    for case in range(6):
        version=case%3;seed=0xffffffff if case//3 else 0;h=64+case*128
        source=j[h+4];sf=j[h+5];begin=j[h+7];end=j[h+19];base=j[h+62]
        expected=[0]*32
        for off,value in {0x44:seed,0x40:seed,0x3c:seed,0x5c:seed,0x60:seed,0x58:seed,0x54:seed,0x70:sf,
            0x68:0x12345678,0x6c:8,0x64:3,0x74:(seed+4)&0xffffffff}.items():expected[off//4]=value
        ef=(sf&~0x8d5)|addflags(seed,4)
        out=[0x778899aa,0x66778899,0x55667788,(source-4)&0xffffffff,0x44556677,0x33445566,0,(seed+4)&0xffffffff,ef]
        events=[list(j[2048+n*16:2064+n*16])for n in range(begin,min(end,880))]if 0<=begin<=end<=880 else[]
        cs=dict(identity=list(j[h:h+4])==[case,version,seed,mode],source_is_kernel_stack=source>=0x80000000,
            loaded_unit_base=base==(module_base+spec['payload_RVA']+version*spec['unit_bytes'])&0xffffffff,
            context=list(j[h+20:h+52])==expected,source_preserved=list(j[h+52:h+61])==[seed]*8+[sf],
            all_required_GPR_FLAGS=list(j[h+8:h+17])==out,record_bounds=0<=begin<=end<=880,
            record_count=j[h+6]==end-begin,TF_cleared_at_return=not(j[h+16]&0x100))
        if mode:
            cs.update(actual_CPL0=bool(events)and all(e[13:15]==[8,0x10]for e in events),
                event_identity=all(e[:2]==[case,version]for e in events),ready_snapshot_once=j[h+18]==1,
                native_exception_code=all(e[2]==(0x80000004 if mode==1 else 0x80000003)for e in events))
            ready=[e for e in events if e[3]==125]
            cs['ready_GPRs']=len(ready)==1 and ready[0][5:13]==[(seed+4)&0xffffffff,0,0x33445566,(base+18-0xf2c52)&0xffffffff,
                (source-196)&0xffffffff,(source-24)&0xffffffff,source,(source-168)&0xffffffff]
            cs['ready_defined_FLAGS']=len(ready)==1 and ready[0][4]&0xfd5==ef&0xfd5
            if mode==1:
                border=[e for e in events if e[15]==1];body=[e[3]for e in events if e[15]!=1]
                cs.update(version_own_trace=body==plan['expected_TF_body_PC_traces'][version],
                    optional_CALL_border=len(border)<=1 and all(e[3]==0xfffffffe for e in border),
                    one_return_event=sum(e[15]==2 for e in events)==1)
            else:cs['one_own_breakpoint']=len(events)==1 and events[0][3]==125 and events[0][15]==3
        else:cs.update(no_exception_events=not events and begin==end and j[h+6]==0,normal_snapshot=j[h+18]==0)
        partition.extend(range(begin,min(end,880)))
        cases.append(dict(case=case,version=version,seed=seed,source_FLAGS=sf,checks=cs,passed=all(cs.values()),events=len(events),PC_trace=[e[3]for e in events]))
    checks.update(case_checks=all(c['passed']for c in cases),record_partition=partition==list(range(j[3])))
    passed=all(checks.values())
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,passed=passed,cases=cases,total_events=j[3],
        loader_header=list(loader[:32]),actual_driver_path=actual_path,kernel_header=list(j[:32]),module_base=module_base,
        journal_sha256=sha(journal),protocol_sha256=sha(OUT/'kernel-prefix-probe-async-r1/predeclared.json'),
        analyzer_sha256=sha(Path(__file__)),driver_sha256=sha(driver),
        original_NT4_native_CPL0_dispatch_and_ordinary_SEH=True,
        functional_continuation_required_not_identical_version_step_counts=True,
        private_prefix_only_not_full_MM_helper_or_optimized_system_image=True,
        no_KD_NMI_or_RF1_general_certificate=True,no_timing_claim_or_automatic_admission=True))
    print('NT4 owned CPL0 prefix',mode,'pass',passed,'events',j[3],
        'failed_checks',[k for k,v in checks.items()if not v],'failed_cases',[(c['case'],[k for k,v in c['checks'].items()if not v])for c in cases if not c['passed']],flush=True)


if __name__=='__main__':main(sys.argv[1],sys.argv[2])
