from v57_common import *

def main(name):
    folder=OUT/'AddLarge-DB'/name;r=read(folder/'reports/rom/result.json');plan=read(OUT/'AddLarge-DB/predeclared.json');cpu=r['effective_cpu_model']
    cpu_ok=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_debug_regs_486')==0 and cpu.get('cpu_use_dynarec')==0
    rows=[]
    for spec,j in zip(plan['cases'],r['rows']):
        A=j[16]|(j[17]<<32);B=j[18]|(j[19]<<32)
        expected=(1,77)if spec['action']==0 or spec['version']==1 else(0,1)
        checks=dict(identity=j[:3]==[spec['id'],spec['version'],spec['action']],one_DB=j[3]==1,exact_next_PC=j[4]==spec['expected_debug_return_PC'],
            data_B0=bool(j[6]&1),watched_EAX=j[7]==0x90000,argument_before=j[9]==0x90000,
            argument_after=j[10]==(0x90008 if spec['action']else 0x90000),DR7=j[11]==0xf0501,IRQ_disabled=not(j[5]&0x200),
            resumed_object_values=(A,B)==expected,returned_old64=j[20]==j[21]==0,stack=j[22]==0x9f000,argument_retained=j[24]==j[10])
        rows.append(dict(**spec,checks=checks,passed=all(checks.values()),A=A,B=B,return_EAX=j[20],return_EDX=j[21],return_FLAGS=j[23],raw=j))
    complete=r['marker']=='0x57dbd00d'and r['records_completed']==4 and len(rows)==4
    flags_equal=complete and rows[0]['return_FLAGS']==rows[1]['return_FLAGS']and rows[2]['return_FLAGS']==rows[3]['return_FLAGS']
    valid=complete and cpu_ok and flags_equal and all(x['passed']for x in rows)
    emit('AddLarge-DB/'+name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,complete=complete,CPU_386_qualification=cpu_ok,
        all_predeclared_checks_pass=valid,rows=rows,paired_return_FLAGS_equal=flags_equal,
        native_model_debug_argument_edit_difference_confirmed=valid,
        controls_A1_B77_both=True if valid else None,edit_reference_A0_B1_vs_candidate_A1_B77=True if valid else None,
        prior_v56_abstract_intervention_negative_preserved=True,new_actual_model_DB_delivery_and_IRETD_resume_not_an_abstract_hook=True,
        NT4_debug_handler_not_used_or_certified=True,actual_silicon_or_NMI_or_unconditional_kernel_substitution_not_certified=True,
        no_performance_ISO_patch_or_admission=True,source_result_sha256=sha(folder/'reports/rom/result.json'),plan_sha256=sha(OUT/'AddLarge-DB/predeclared.json')))
    print('AddLarge actual modelDB:',valid,'complete',complete,'386',cpu_ok,'rows',[(x['action'],x['version'],x['A'],x['B'],x['passed'])for x in rows],flush=True)

if __name__=='__main__':main(sys.argv[1])
