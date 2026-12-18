from v57_common import *


def main(name):
    folder=OUT/'AddLarge-pop-DB'/name
    r=read(folder/'reports/rom/result.json');plan=read(OUT/'AddLarge-pop-DB/predeclared.json')
    binding=read(OUT/'AddLarge-pop-DB/execution-binding.json')
    assert binding['plan_sha256']==sha(OUT/'AddLarge-pop-DB/predeclared.json')
    old=read(OUT/'AddLarge-DB/r1-analysis.json');assert sha(OUT/'AddLarge-DB/r1-analysis.json')==binding['reference_analysis_sha256']
    cpu=r['effective_cpu_model'];cpu_ok=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_debug_regs_486')==0 and cpu.get('cpu_use_dynarec')==0
    rows=[]
    for spec,j in zip(plan['cases'],r['rows']):
        ref=next(x for x in old['rows']if x['action']==spec['action']and x['version']==0)
        A=j[16]|(j[17]<<32);B=j[18]|(j[19]<<32)
        checks=dict(identity=j[:3]==[spec['id'],1,spec['action']],one_DB=j[3]==1,
            exact_next_PC=j[4]==spec['expected_debug_return_PC'],data_B0=bool(j[6]&1),watched_EAX=j[7]==0x90000,
            argument_before=j[9]==0x90000,argument_after=j[10]==(0x90008 if spec['action']else 0x90000),
            DR7=j[11]==0xf0501,IRQ_disabled=not(j[5]&0x200),returned_old64=j[20]==j[21]==0,
            stack=j[22]==0x9f000,argument_retained=j[24]==j[10],
            reference_A_B=(A,B)==(ref['A'],ref['B']),reference_FLAGS=j[23]==ref['return_FLAGS'])
        rows.append(dict(**spec,checks=checks,passed=all(checks.values()),A=A,B=B,raw=j))
    complete=r['marker']=='0x57dbd00d'and r['records_completed']==2 and len(rows)==2
    passed=complete and cpu_ok and all(x['passed']for x in rows)
    emit('AddLarge-pop-DB/'+name+'-analysis.json',dict(time_UTC=utcnow(),passed=passed,complete=complete,CPU=cpu,
        rows=rows,reference_analysis_sha256=binding['reference_analysis_sha256'],
        accepted_original_cases_reused_not_replayed=True,only_new_candidate_body_executed=True,
        this_argument_edit_policy_matches_original_if_passed=True,
        no_NT4_KD_NMI_fault_or_universal_debugger_certificate=True,
        previous_removed_reload_negative_retained=True,no_system_admission=True))
    print('POP candidate-only exact datawatch:',passed,[(x['action'],x['A'],x['B'],x['passed'])for x in rows],flush=True)
    assert passed


if __name__=='__main__':main(sys.argv[1])
