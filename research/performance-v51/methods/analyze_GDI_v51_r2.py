"""Separate debugger, pixel/API, exception and incomplete-process evidence."""
from v51_common import *

def main():
    name=sys.argv[1];folder=OUT/name;path=folder/'V51GDI.BIN'
    assert path.exists(),'Extract a partial journal only after its own VM is stopped'
    words=struct.unpack('<65536I',path.read_bytes());assert words[0]==0x5103da7a
    count=words[1];assert count<2700
    rows=[words[64+i*24:88+i*24]for i in range(count)]
    steps=[r for r in rows if r[0]==1];summaries=[r for r in rows if r[0]==2]
    debugger=[]
    for seed in range(4):
        pair=[r for r in summaries if r[1]==seed]
        if len(pair)!=2:continue
        a=next(r for r in pair if r[2]==0);b=next(r for r in pair if r[2]==1)
        debugger.append(dict(seed=a[5],original_steps=a[3],new_steps=b[3],
            step_counts_correct=a[3]==6 and b[3]==5,
            whole_final_GPR_and_flags_equal=a[8:17]==b[8:17],original_state=list(a[8:17]),new_state=list(b[8:17])))
    modules={r[1]:dict(base=r[2],function=r[3],last_error=r[4])for r in rows if r[0]==3}
    cases=[]
    white=2166136261
    for i in range(16384):white=((white^0xffffff)*16777619)&0xffffffff
    for test in range(8):
        pair=[r for r in rows if r[0]==4 and r[1]==test]
        if len(pair)!=2:continue
        a=next(r for r in pair if r[2]==0);b=next(r for r in pair if r[2]==1)
        cases.append(dict(test=test,count=a[6],original_return=a[3],new_return=b[3],
            original_last_error=a[4],new_last_error=b[4],original_pixel_hash=a[5],new_pixel_hash=b[5],
            return_error_hash_match=a[3:6]==b[3:6],original_changed_pixels=a[5]!=white,new_changed_pixels=b[5]!=white))
    fields=['exception','EIP_minus_alias','parameter_count','access_kind','access_address','EFlags','EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI']
    faults=[]
    for test in range(4):
        pair=[r for r in rows if r[0]==5 and r[1]==test]
        if len(pair)!=2:continue
        a=next(r for r in pair if r[2]==0);b=next(r for r in pair if r[2]==1)
        faults.append(dict(test=['noaccess-abort','guard-retry','readonly','invalid-HDC-abort'][test],
            original_return=a[3],new_return=b[3],original_fault_count=a[4],new_fault_count=b[4],
            original_context=dict(zip(fields,a[8:22])),new_context=dict(zip(fields,b[8:22])),
            raw_record_differences=[k for k,x,y in zip(fields,a[8:22],b[8:22])if x!=y]))
    runtime=read(folder/'reports/run/result.json')
    complete=words[3]==0x5103d00d
    passed=complete and not words[2]and len(debugger)==4 and len(cases)==8 and len(faults)==4
    emit(name+'-functional-analysis.json',dict(journal_sha256=sha(path),complete=complete,
        guest_errors=words[2],records=count,debugger_steps=len(steps),debugger=debugger,
        alias_modules=modules,PolyTextOutW_cases=cases,exception_pairs=faults,
        component_fixture_passed=passed,bugcheck=runtime.get('bugcheck'),
        runtime_sha256=sha(folder/'reports/run/result.json'),
        alias_modules_are_not_canonical_system_GDI=True,
        differences_due_to_distinct_alias_bases_not_automatically_system_regressions=True,
        same_address_timing_not_performed_here=True,
        whole_module_code_consumers_pending=True,system_admission=False,
        actual_one_hour_stability_completed=False))
    print(json.dumps(dict(complete=complete,guest_errors=words[2],records=count,debugger=debugger,cases=cases,fault_pairs=faults,passed=passed)),flush=True)

if __name__=='__main__':main()
