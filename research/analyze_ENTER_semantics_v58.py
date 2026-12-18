"""Conformance result, including retained model failures, not an admission oracle."""
from v58_common import *

def sub_flags(a,b,entry):
    value=(a-b)&0xffffffff;mask=0x8d5
    flags=int(a<b)|((value&255).bit_count()%2==0)*4|(((a^b^value)>>4)&1)*16|int(value==0)*64|((value>>31)&1)*128|(((a^b)&(a^value)>>0&0x80000000)!=0)*2048
    return(entry&~mask)|flags|2

def main(name):
    bank=OUT/'ENTER-semantics';plan=read(bank/'predeclared.json');path=bank/name/'reports/rom/result.json';r=read(path)
    rows=[]
    for c,v in zip(plan['cases'],r['rows']):
        expected=[0xa55aa55a,0x11223344,0x55667788,0x2468ace0,c['expected_final_ESP'],c['expected_final_EBP'],0x31415926,0x27182818]
        flags=sub_flags(c['entry_SP']-4,160,plan['entry_flags'])if c['version']==0 else plan['entry_flags']
        checks=dict(record_ID=v[0]==c['id'],version=v[1]==c['version'],fault_count=v[3]==c['expected_faults'],
            GPRs=v[16:24]==expected,FLAGS=v[24]==flags,selectors=v[25:27]==[27,35],
            saved_frame=v[27:31]==[0x13579bdf,0x27182818,0x31415926,0x2468ace0],completion_PC=v[31]==c['expected_complete_PC'])
        if c['expected_faults']:
            checks.update(fault_vector=v[4]==12,fault_PC=v[5]==c['expected_first_fault_PC'],fault_error=v[6]==0,fault_selectors=v[40:42]==[27,35])
        rows.append(dict(id=c['id'],family=c['family'],version=c['version'],checks=checks,passed=all(checks.values()),
            expected_final_flags=hex(flags),observed_final_flags=hex(v[24]),expected_fault_PC=c['expected_first_fault_PC'],observed_fault_PC=v[5],
            fault_ESP=v[7],fault_EBP=v[8],fault_FLAGS=hex(v[9]),fault_GPRs=v[32:40],raw_record=v))
    cpu=r['effective_cpu_model'];cpu_ok=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0
    # Family spellings are recorded verbatim and examined before qualification.
    result=dict(time_UTC=utcnow(),native_result_sha256=sha(path),plan_sha256=sha(bank/'predeclared.json'),CPU=cpu,CPU_expected_386DX40=cpu_ok,
        completed=r['marker']=='0x58e8d00d'and r['records_completed']==8,rows=rows,all_case_checks_pass=all(x['passed']for x in rows),
        no_NT4_handler_full_helper_or_timing_certificate=True,no_candidate_admitted=True,
        offdomain_model_failure_does_not_by_itself_invalidate_flat_domain_PIT=True,
        raw_record_field2_known_builder_family_index_not_used_as_oracle=True)
    emit('ENTER-semantics/'+name+'-analysis.json',result)
    print('ENTER semantic cases',sum(x['passed']for x in rows),'/',len(rows),'CPU',cpu,'complete',result['completed'],flush=True)

if __name__=='__main__':main(sys.argv[1])
