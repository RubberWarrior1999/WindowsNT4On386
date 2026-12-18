from v58_common import *
from analyze_ENTER_TF_NT4_v58 import addflags

def main(name):
    folder=OUT/name;meta=read(OUT/(name+'-result.json'));plan=read(OUT/'prefix-argument-AV/predeclared-r2.json');oracle=read(OUT/'prefix-argument-AV/fault-frontier-oracle.json')
    journal=folder/plan['journal'];assert sha(journal)==meta['journal_sha256'];j=struct.unpack('<16384I',journal.read_bytes());cpu=meta['CPU']
    checks=dict(magic=j[0]==0x58e65a7a,complete=j[2]==0x58e6d00d,no_errors=j[1]==0,cases=j[3]==12,faults=j[4]==6,recovered=j[9]==6,TIB_restored=j[10]==12,
        context_size=j[7]==204,own_exe=meta['diagnostic_exe_sha256']==plan['exe_sha256'],code_address=j[5]==plan['code_address'],region_nonzero=bool(j[6]),
        runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d,
        CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0)
    rows=[]
    for case in range(12):
        h=64+case*256;family=case//6;seed=plan['seeds'][(case%6)//3];version=case%3;sp=j[h+4];source=sp+20;sf=j[h+5]
        expected=[0]*32
        for offset,value in {0x44:seed,0x40:seed,0x3c:seed,0x5c:seed,0x60:seed,0x58:seed,0x54:seed,0x70:sf,0x68:0x12345678,0x6c:8,0x64:3,0x74:(seed+4)&0xffffffff}.items():expected[offset//4]=value
        flags=(sf&~0x8d5)|addflags(seed,4);out=[0x778899aa,0x66778899,0x55667788,source-4,0x44556677,0x33445566,0,(seed+4)&0xffffffff,flags]
        cs=dict(identity=list(j[h:h+4])==[case,family,version,seed],entry_stack=sp==j[6]+0x5ff8,source_flags=sf==0x202,
            fault_count=j[h+6]==family,completed=j[h+7]==2,GPR_FLAGS=list(j[h+8:h+17])==out,
            context=list(j[h+20:h+52])==expected,source=list(j[h+52:h+61])==[seed]*8+[sf],handler_errors=j[h+61]==0,actual_entry_flags=j[h+63]==0x202)
        fault=None
        if family:
            prediction=next(r for r in oracle['rows']if r['seed']==seed and r['version']==version);c=list(j[h+64:h+115]);after=list(j[h+116:h+167])
            observed=dict(edi=c[39],esi=c[40],ebx=c[41],edx=c[42],ecx=c[43],eax=c[44],ebp=c[45],esp=c[49])
            predicted=dict(prediction['expected_fault_GPRs']);delta=sp-prediction['relative_SP']
            for r in ['esp','ebp']:predicted[r]=(predicted[r]+delta)&0xffffffff
            if version in [0,2]:predicted['edi']=(predicted['edi']+delta)&0xffffffff
            mask=prediction['FLAGS_defined_comparison_mask']
            cs.update(AV_code=j[h+168]==0xc0000005,AV_read=j[h+172]>=2 and j[h+173]==0,
                AV_address=j[h+174]==sp+8,exception_and_context_PC=j[h+171]==c[46]==j[5]+plan['units'][version]['argument_load_offset'],
                own_establisher=j[h+177]==j[6]+0x7f00,context_not_modified_by_handler=c==after,old_page_protection=j[h+62]==1,
                fault_GPRs=observed==predicted,fault_defined_FLAGS=c[48]&mask==prediction['expected_fault_FLAGS']&mask,
                transient_context=list(j[h+192:h+224])==prediction['expected_transient_context'])
            fault=dict(PC=c[46],FLAGS=c[48],RF=bool(c[48]&0x10000),GPRs=observed,predicted_GPRs=predicted,transient_context=list(j[h+192:h+224]))
        rows.append(dict(case=case,family='argument_AV'if family else'own_stack_normal',version=version,seed=seed,checks=cs,passed=all(cs.values()),fault=fault))
    checks['case_checks']=all(r['passed']for r in rows)
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),cases=rows,journal_sha256=sha(journal),
        plan_sha256=sha(OUT/'prefix-argument-AV/predeclared-r2.json'),oracle_sha256=sha(OUT/'prefix-argument-AV/fault-frontier-oracle.json'),analyzer_sha256=sha(Path(__file__)),
        same_final_promised_state_with_predeclared_distinct_fault_representations=True,
        actual_NT4_user_SEH_dispatch_and_NtContinue_recovery=True,own_TIB_SEH_fields_restored=True,
        native_CPL0_KD_NMI_ENTER_allocation_fault_full_helper_or_admission_certificate=False,no_timing_claim=True))
    print('NT4 argument AV recovery',all(checks.values()),'failed',[(r['case'],[k for k,v in r['checks'].items()if not v])for r in rows if not r['passed']],flush=True)

if __name__=='__main__':main(sys.argv[1])
