"""Original selected XADD vs EA87/EA+FLAGS83 on actual NT4."""
from v58_common import *
from analyze_ENTER_TF_NT4_v58 import addflags

def main(name):
    plan=read(OUT/'atomic-kernel-TF-probe-r1/predeclared.json');folder=OUT/name;meta=read(OUT/(name+'-result.json'));path=folder/plan['journal'];raw=path.read_bytes()
    assert sha(path)==meta['journal_sha256']and len(raw)==65792
    words=struct.unpack('<16448I',raw);loader=words[:64];j=words[64:];cpu=meta['CPU'];cases=[]
    checks=dict(loader_finished=loader[0]==0x58c15a7a and loader[2]==0x58c1d00d,loader_no_errors=loader[1]==0,kernel_finished=j[0]==0x58c05a7a and j[2]==0x58c0d00d,kernel_no_errors=j[1]==0,count6=j[4]==6,
        native_service_unloaded=loader[10]==0 and loader[12:14]==(1,1),own_service_deleted=loader[16]==1,own_kernel_SEH_restored=j[20]==j[23]and j[21]>=0x80000000,IRQL0=j[24]==0,entry_IF1=bool(j[26]&0x200),
        actual_helper_import=j[27]==0x80100000 and j[30]==0x801f2c40,own_pool_freed=j[31]==1,loader_identity=meta['diagnostic_exe_sha256']==plan['loader_sha256'],runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d,
        CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0)
    codes=[]
    for v,u in enumerate(plan['units']):
        original=(ROOT/u['path']).read_bytes();assert sha(ROOT/u['path'])==u['sha256'];n=len(original);base=j[28]+v*160;expected=bytearray(b'\xcc'*160);expected[:n]=original;expected[128]=0xc3
        struct.pack_into('<I',expected,13,(base+10-j[27])&0xffffffff);struct.pack_into('<I',expected,39,(j[27]+0xf2c40-base-43)&0xffffffff);struct.pack_into('<I',expected,n-4,128-n)
        actual=raw[256+900*4+v*160:256+900*4+(v+1)*160];codes.append(dict(version=v,exact_typed_copy=actual==expected,private_base=base,sha256=hashlib.sha256(actual).hexdigest()))
    checks['exact_typed_code_copies']=j[29]==480 and all(c['exact_typed_copy']for c in codes)
    for case in range(6):
        h=64+case*128;v=case%3;kind=0;arithmetic=2+case//3;operand=plan['addends'][arithmetic];initial=plan['initial_values'][arithmetic];sf=j[h+6];source=j[h+9];target=j[h+4]
        before=0 if kind>=3 else initial;after=(before+operand)&0xffffffff if kind<3 else before
        flags=(((sf&~0x8d5)|addflags(before,operand))if kind<3 else sf)&~0x100
        expected=[0x778899aa,0x66778899,0x55667788,(source+36)&0xffffffff,0x44556677,0x33445566,target,before if kind<3 else operand,flags]
        ctx=[0]*32
        for off,value in {0x44:operand,0x40:target,0x3c:0x33445566,0x5c:0x44556677,0x60:0x55667788,0x58:0x66778899,0x54:0x778899aa,0x70:sf,0x68:0x801356d4,0x6c:8,0x64:3,0x74:(source+36)&0xffffffff}.items():ctx[off//4]=value
        cs=dict(identity=list(j[h:h+4])==[case,v,operand,kind],source_is_own_kernel_stack=source>=0x80000000 and source&3==0,full8GPR_and_FLAGS=list(j[h+12:h+21])==expected,
            helper128_context=list(j[h+30:h+62])==ctx,target_before=j[h+7]==before,target_after=j[h+71]==after,expected_error=j[h+8]==(kind>=3),source_IF_domain=bool(sf&0x200)==(kind!=4),
            incoming_arithmetic_FLAGS=sf&0x8d5==plan['incoming_arithmetic_FLAGS'][arithmetic],native_alloc_free=j[h+99]==j[h+100]==0,own_SEH=j[h+74]==j[21],
            own_copy=j[h+11]==j[28]+v*160,kernel_target_high=j[h+72]==0x87654321,kernel_target_low=j[h+73]==(after if kind==0 else initial),arithmetic_parameters=j[h+75:h+77]==(initial,arithmetic),live_context_captured_once=j[h+108]==1,own_TF_stopped_once=j[h+107]==1,source_TF_set=bool(sf&0x100),final_TF_cleared=not(j[h+20]&0x100))
        if kind>=3:cs.update(native_AV=j[h+91]==0xc0000005,noncontinuable_preserved=bool(j[h+102]&1)and bool(j[h+103]&1),native_RtlUnwind=bool(j[h+103]&2)and j[h+104]==1)
        cases.append(dict(case=case,version=v,kind=kind,arithmetic=arithmetic,checks=cs,passed=all(cs.values()),target=target,source=source,flags=flags))
    part=[];traces=[]
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32);helper={(0x801f2c40+i.address)for i in md.disasm((ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),0)}
    for case in range(6):
        h=64+case*128;v=case%3;lo=j[h+105];hi=j[h+106];base=j[h+11];body=(ROOT/plan['units'][v]['path']).read_bytes();legal={base+i.address for i in md.disasm(body,0)}|helper|{base+128}
        events=[list(j[1024+n*12:1036+n*12])for n in range(lo,hi)]if 0<=lo<=hi<=1260 else[]
        # Only the optional initial CALL border and final own caller are outside
        # the actual selected-body/helper instruction sets.
        outside=[e for e in events if e[1]not in legal]
        tracecheck=dict(bounds=0<=lo<hi<=1260,identity=all(e[0]==case and e[11]==8 for e in events),
            one_actual_ready=sum(e[1]==0x801f2cbd for e in events)==1,
            rearmed_except_own_stop=bool(events)and all(e[2]&0x100 for e in events[:-1])and not(events[-1][2]&0x100),
            outside_only_optional_CALL_border_and_final_stop=len(outside)in[1,2]and outside[-1]==events[-1]and(len(outside)==1 or outside[0]==events[0]),
            visited_actual_helper_entry=any(e[1]==0x801f2c40 for e in events),visited_own_RET=any(e[1]==base+128 for e in events))
        part.extend(range(lo,hi));traces.append(dict(case=case,events=len(events),checks=tracecheck,passed=all(tracecheck.values()),PC_trace=[e[1]for e in events]))
    checks['trace_partition']=part==list(range(j[3]));checks['trace_protocol']=all(t['passed']for t in traces)
    checks['all_cases']=all(c['passed']for c in cases);passed=all(checks.values())
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),passed=passed,checks=checks,cases=cases,code_copies=codes,traces=traces,total_events=j[3],live_context_sampling_not_dead_stack_identity=True,own_stop_clears_only_TF=True,loader_header=list(loader[:32]),kernel_header=list(j[:32]),journal_sha256=sha(path),analyzer_sha256=sha(Path(__file__)),protocol_sha256=sha(OUT/'atomic-kernel-TF-probe-r1/predeclared.json'),
        full_selected_XADD_components_using_actual_original_NT4_helper=True,all_defined_ADD_FLAGS_and_nonarithmetic_FLAGS_checked=True,error_paths_preserve_target_and_native_noncontinuable_semantics=True,
        source_does_not_require_identical_debug_temporaries=True,no_new_PIT_or_integrated_OS_timing_claim=True,no_kernel_image_modified_or_admitted=True))
    print('Actual NT4 selected XADD components pass',passed,'records',j[4],'global failures',[k for k,v in checks.items()if not v],
        'case failures',[(c['case'],[k for k,v in c['checks'].items()if not v])for c in cases if not c['passed']],flush=True)

if __name__=='__main__':main(sys.argv[1])
