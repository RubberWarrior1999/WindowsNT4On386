from v58_common import *
from analyze_ENTER_TF_NT4_v58 import addflags

def main(name):
    bank=OUT/'taskgate-prefix';plan=read(bank/'predeclared.json');oracle=read(bank/'frontier-oracle.json');path=bank/name/'reports/rom/result.json';r=read(path);rows=[]
    for c,pred,v in zip(plan['cases'],oracle['rows'],r['rows']):
        seed=c['seed'];sp=c['entry_SP'];source=c['source'];expected=[0]*32
        for offset,value in {0x44:seed,0x40:seed,0x3c:seed,0x5c:seed,0x60:seed,0x58:seed,0x54:seed,0x70:0x202,0x68:0x12345678,0x6c:8,0x64:3,0x74:(seed+4)&0xffffffff}.items():expected[offset//4]=value
        finalregs=[(seed+4)&0xffffffff,0,0x55667788,0x2468ace0,sp+20,0x13579bdf,0x31415926,0x27182818]
        flags=(c['entry_flags']&~0x8d5)|addflags(seed,4);mask=pred['defined_FLAGS_mask']
        checks=dict(identity=v[:3]==[c['id'],c['version'],seed],one_task_consumer=v[3]==1,
            incoming_available_after_return=v[5]==0x89,current_busy_after_return=v[6]==0x8b,incoming_busy_in_handler=v[7]==0x8b,
            final_GPRs=v[8:16]==finalregs,final_FLAGS=v[16]==flags,returned_TR=v[17]==0x28,
            outgoing_GPRs=v[24:32]==pred['interrupted_GPRs'],outgoing_EIP=v[32]==pred['expected_saved_EIP'],
            outgoing_defined_FLAGS=v[33]&mask==pred['interrupted_FLAGS']&mask,
            handler_TR=v[34]==0x58,backlink=v[35]==0x28,incoming_FLAGS_NT_IF=v[39]==0x4002,
            final_context=v[40:72]==expected,source_preserved=v[72:81]==[seed]*8+[0x202],
            transient_context=v[88:120]==pred['transient_context'],
            incoming_GPRs_loaded_from_TSS=v[120:128]==[0xaa000000,0xaa000001,0xaa000002,0xaa000003,0x9d000,0xaa000005,0xaa000006,0xaa000007])
        rows.append(dict(id=c['id'],version=c['version'],entry_FLAGS=c['entry_flags'],seed=seed,checks=checks,passed=all(checks.values()),
            outgoing_GPRs=v[24:32],outgoing_FLAGS=v[33],outgoing_PC=v[32],transient_context=v[88:120]))
    cpu=r['effective_cpu_model'];checks=dict(completed=r['marker']=='0x58a1d00d'and r['records_completed']==24,
        all_cases=len(rows)==24 and all(x['passed']for x in rows),CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0)
    emit('taskgate-prefix/'+name+'-analysis.json',dict(time_UTC=utcnow(),checks=checks,passed=all(checks.values()),rows=rows,
        result_sha256=sha(path),plan_sha256=sha(bank/'predeclared.json'),oracle_sha256=sha(bank/'frontier-oracle.json'),analyzer_sha256=sha(Path(__file__)),
        actual_model_CPL0_taskgate_save_nonempty_consumer_and_task_return=True,
        each_version_checked_against_own_transient_representation_and_same_final_contract=True,
        software_INT2_not_NMI_pin_delivery_priority_blocking_nesting=True,
        no_actual_NT4_HAL_KD_dump_taskgate_or_full_helper_certificate=True,no_PIT_or_system_admission=True))
    print('CPL0 task-gate prefix recovery',all(checks.values()),'passed',sum(x['passed']for x in rows),'/',len(rows),
        'failed',[(x['id'],[k for k,v in x['checks'].items()if not v])for x in rows if not x['passed']],flush=True)

if __name__=='__main__':main(sys.argv[1])
