"""Report complete/partial raw exception observations, without filling missing cases."""
from v51_common import *
from inspect_installed_boot import FAT16

def main():
    name=sys.argv[1];folder=OUT/name;path=folder/'V51REFX.BIN'
    if not path.exists():
        assert not(OUT/'active-vm.lock').exists(),'Do not read a live disk'
        matches=[]
        for disk in ['boot-cd-classic.img','disk-cas-lab.img']:
            fs=FAT16(folder/'vm'/disk)
            try:
                if '/V51REFX.BIN'in fs.files:matches.append(fs.content('/V51REFX.BIN'))
            finally:fs.close()
        assert len(matches)==1,('Journal missing or ambiguous',len(matches))
        put(path,matches[0])
    words=struct.unpack('<16384I',path.read_bytes());assert words[0]==0x5104da7a
    count=words[1];assert count<=8
    fields=['exception','EIP','EFlags','EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI','parameter_count','access_kind','access_address']
    rows=[]
    for i in range(count):
        w=words[64+32*i:64+32*(i+1)]
        rows.append(dict(test=['readwrite','guard-retry','readonly-abort','noaccess-abort'][w[0]],
            arm=['original-InterlockedIncrement','native-seven-bytes'][w[1]],returned=w[2],count=w[3],
            faults=w[4],fixture_saved_ESP=w[5],context=dict(zip(fields,w[8:22]))))
    pairs=[]
    for test in range(4):
        selected=[r for r in rows if r['test']==['readwrite','guard-retry','readonly-abort','noaccess-abort'][test]]
        if len(selected)!=2:continue
        old=next(r for r in selected if r['arm']=='original-InterlockedIncrement')
        new=next(r for r in selected if r['arm']=='native-seven-bytes')
        differing=[k for k in fields if old['context'][k]!=new['context'][k]]
        pairs.append(dict(test=old['test'],raw_context_differences=differing,
            normal_return_and_count_match=(old['returned'],old['count'])==(new['returned'],new['count']),
            original_exception_stack_delta=old['context']['ESP']-old['fixture_saved_ESP'] if old['faults']else None,
            native_exception_stack_delta=new['context']['ESP']-new['fixture_saved_ESP'] if new['faults']else None))
    runtime=read(folder/'reports/run/result.json')
    result=dict(journal_sha256=sha(path),completed_cases=count,expected_cases=8,
        guest_reported_errors=words[2],final_marker=words[3],complete=words[3]==0x5104d00d and count==8,
        last_started_test=words[7],last_started_arm=words[8],rows=rows,pairs=pairs,
        runtime_result_sha256=sha(folder/'reports/run/result.json'),bugcheck=runtime.get('bugcheck'),
        CPU=runtime.get('effective_cpu_model'),bounded_memory_fixture=True,real_COM_object=False,
        top_level_filter_records_before_fixture_recovery=True,general_SEH_or_debug_modified=False,
        code_buffer_same_address_both_arms=True,code_bytes_changed_between_arms=True,
        no_global_raw_SEH_equivalence_claim=True,AddRef_certified=False)
    emit(name+'-exception-analysis.json',result)
    print(json.dumps(dict(completed_cases=count,complete=result['complete'],errors=words[2],pairs=pairs,bugcheck=result['bugcheck'])),flush=True)

if __name__=='__main__':main()
