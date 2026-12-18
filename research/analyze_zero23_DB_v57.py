from v57_common import *

def main(name):
    f=OUT/'context-zero23-DB'/name;r=read(f/'reports/rom/result.json');plan=read(OUT/'context-zero23-DB/predeclared.json');cpu=r['effective_cpu_model'];rows=[]
    cpuok=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_debug_regs_486')==0 and cpu.get('cpu_use_dynarec')==0
    for s,j in zip(plan['cases'],r['rows']):
        context=struct.pack('<32I',*j[32:64]);expected=bytearray(128)
        for off in [0x3c,0x40,0x44,0x54,0x58,0x5c,0x60]:struct.pack_into('<I',expected,off,0x13579bdf)
        for off,v in [(0x54,s['expected_context54']),(0x64,3),(0x68,0x801f7699),(0x6c,8),(0x70,0x202),(0x74,0x13579be3)]:struct.pack_into('<I',expected,off,v)
        checks=dict(identity=j[:3]==[s['id'],s['version'],s['action']],watch_count=j[3]==s['expected_watch_count'],no_overflow=j[29]==0,
            DR7=j[30]==0xd0501,first_DR6_B0=bool(j[6]&1),first_IF0=not(j[5]&0x200),
            first_value=j[10]==(0x13579bdf if s['version']else 0),first_source=j[11]==0x13579bdf,
            returned_EAX_EDX=j[20]==j[21]==0x400000,returned_PTE=j[22]==j[27],stack=j[23]==0x90000800,FLAGS=j[24]==0x46,
            field44=j[25]==s['expected_context54'],source7=j[26]==s['expected_source0'],pte=j[27]&~0x60==0x600007,whole_context=context==bytes(expected))
        if not s['version']:checks['second_DR6_B0']=bool(j[14]&1);checks['second_value']=j[18]==s['expected_context54']
        events=[dict(EIP=hex(j[a]),FLAGS=hex(j[a+1]),DR6=hex(j[a+2]),EAX=hex(j[a+3]),ECX=j[a+4],EDI=hex(j[a+5]),watched_value=hex(j[a+6]),source7=hex(j[a+7]))for a in [4,12][:min(j[3],2)]]
        rows.append(dict(**s,checks=checks,passed=all(checks.values()),events=events,context_hex=context.hex(),raw=j))
    complete=r['marker']=='0x57d3d00d'and r['records_completed']==4 and len(rows)==4
    controls=complete and rows[0]['context_hex']==rows[1]['context_hex'];negative=complete and rows[2]['context_hex']!=rows[3]['context_hex'];valid=cpuok and complete and controls and negative and all(x['passed']for x in rows)
    emit('context-zero23-DB/'+name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,complete=complete,CPUok=cpuok,rows=rows,controls_whole_context_equal=controls,
        first_watch_source_edit_changes_final_context_differently=negative,predeclared_native_model_property_confirmed=valid,
        model_data_watch_delivery_and_real_IRETD_resume_used=True,REP_resume_EIP_and_remaining_ECX_observed_not_assumed=True,
        live_CPU_flags_and_copied_source_flags_separate=True,necessary_debugger_action_mapping_still_open=True,
        no_claim_all_bounded_Performance_R53_admission_impossible=True,
        actual_NT4_debug_handler_not_used_or_certified=True,actual_silicon_NMI_exception_or_global_system_not_certified=True,
        no_unconditional_substitution_or_OS_patch_or_admission=True,source_result_sha256=sha(f/'reports/rom/result.json'),plan_sha256=sha(OUT/'context-zero23-DB/predeclared.json')))
    print('Zero20 actual model data watch:',valid,'controls',controls,'edit difference',negative,'counts',[x['raw'][3]for x in rows],'passed',[x['passed']for x in rows],flush=True)

if __name__=='__main__':main(sys.argv[1])
