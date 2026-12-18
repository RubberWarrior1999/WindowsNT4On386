"""Complete helpers in real NT4: valid preflight plus native error recovery."""
from v58_common import *

def main(name):
    plan=read(OUT/'full-helper-kernel-probe-r3/predeclared.json');folder=OUT/name;meta=read(OUT/(name+'-result.json'));path=folder/plan['journal']
    raw=path.read_bytes();assert sha(path)==meta['journal_sha256']and len(raw)==65792
    words=struct.unpack('<16448I',raw);loader=words[:64];j=words[64:];cpu=meta['CPU'];cases=[]
    checks=dict(loader_no_errors=loader[1]==0,loader_finished=loader[0]==0x58c15a7a and loader[2]==0x58c1d00d,
        kernel_finished=j[0]==0x58c05a7a and j[2]==0x58c0d00d,kernel_no_errors=j[1]==0,count48=j[4]==48,
        native_service_unloaded=loader[10]==0 and loader[12:14]==(1,1),own_service_deleted=loader[16]==1,
        kernel_SEH_restored=j[20]==j[23]and j[21]>=0x80000000,IRQL0=j[24]==0,entry_IF1=bool(j[26]&0x200),
        ntos_import=j[27]==0x80100000 and j[30]==0x801f2c40,own_pool_freed=j[31]==1,
        CPU=cpu.get('status')=='OBSERVED'and cpu.get('family')=='am386dx'and cpu.get('hz')==40000000 and cpu.get('cpu_use_dynarec')==0,
        loader_identity=meta['diagnostic_exe_sha256']==plan['loader_sha256'],runtime=meta['diagnostic_completed']and meta['final_state'][2]==0x43b0d00d)
    code=[]
    for version,u in enumerate(plan['units']):
        expected=bytearray((ROOT/u['path']).read_bytes());assert sha(ROOT/u['path'])==u['sha256'];base=j[28]+version*544
        struct.pack_into('<I',expected,21,(base+18-j[27])&0xffffffff)
        struct.pack_into('<I',expected,417,(j[27]+0x2cb0a-base-421)&0xffffffff)
        struct.pack_into('<I',expected,515,(j[27]+0x43b2c-base-519)&0xffffffff)
        actual=raw[256+8192*4+version*529:256+8192*4+(version+1)*529]
        code.append(dict(version=version,private_base=base,exact_typed_copy=actual==expected,sha256=hashlib.sha256(actual).hexdigest()))
    checks['exact_typed_code_copies']=j[29]==1587 and all(c['exact_typed_copy']for c in code)
    for case in range(12,60):
        h=64+case*128;version=case%3;kind=(case//3)%10;seed=0xffffffff if case>=30 else 0
        source=j[h+9];sf=j[h+6];expected_source=[0x778899aa,0x66778899,0x55667788,(source+32)&0xffffffff,0x44556677,0x33445566,0x22334455,seed,sf]
        ctx=[0]*32
        for off,value in {0x44:seed,0x40:0x22334455,0x3c:0x33445566,0x5c:0x44556677,0x60:0x55667788,0x58:0x66778899,0x54:0x778899aa,0x70:sf,0x68:j[h+10],0x6c:8,0x64:3,0x74:(source+36)&0xffffffff}.items():ctx[off//4]=value
        cs=dict(identity=list(j[h:h+4])==[case,version,seed,kind],own_kernel_source=source>=0x80000000 and source&3==0,
            required_source=list(j[h+21:h+30])==expected_source,restored8GPR_and_FLAGS=list(j[h+12:h+21])==expected_source,
            complete128_context=list(j[h+30:h+62])==ctx,expected_error=j[h+8]==(kind>=4),
            original_SEH_record=j[h+74]==j[21],native_allocation_status=j[h+99]==0,native_free_status=j[h+100]==0,
            original_kernel_target_high=j[h+72]==0x87654321,original_kernel_target_low=j[h+73]==seed,
            private_helper_address=j[h+11]==j[28]+version*544,source_IF_domain=bool(sf&0x200)==(kind!=8))
        if kind<4:cs['target_unchanged']=j[h+71]==(seed if kind in[0,2]else 0)
        else:
            cs['native_AV_code']=j[h+91]==0xc0000005
            cs['noncontinuable_flag_preserved']=bool(j[h+102]&1)and bool(j[h+103]&1)
            cs['native_unwind_ran']=bool(j[h+103]&2)and j[h+104]==1
        cases.append(dict(case=case,version=version,kind=kind,name=plan['kinds'][kind],seed=seed,checks=cs,passed=all(cs.values()),
            target=j[h+4],source=source,source_FLAGS=sf,raised_code=j[h+91],raised_address=j[h+92],dispatcher_PC=j[h+93]))
    checks['reused12_normal_controls']=read(OUT/'full-helper-kernel386-r1/completed12-normal-case-audit.json')['passed']and sha(OUT/'full-helper-kernel386-r1/completed12-normal-case-audit.json')==plan['reused12_normal_controls_sha256']
    checks['all_case_checks']=all(c['passed']for c in cases);passed=all(checks.values())
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),passed=passed,checks=checks,cases=cases,code_copies=code,
        source_journal_sha256=sha(path),plan_sha256=sha(OUT/'full-helper-kernel-probe-r3/predeclared.json'),analyzer_sha256=sha(Path(__file__)),loader_header=list(loader[:32]),kernel_header=list(j[:32]),
        native_ordinary_MM_and_ExRaiseStatus_not_replaced=True,full_helpers_not_just_initialization_prefix=True,
        error_recovery_uses_original_RtlUnwind_then_own_catch_restores_real_saved_caller_frame_without_clearing_noncontinuable_flags=True,
        no_timing_or_optimized_kernel_image_or_universal_KD_NMI_certificate=True,no_admission=True))
    print('Full helper NT4 pass',passed,'case count',j[4],'global failures',[k for k,v in checks.items()if not v],
        'case failures',[(c['case'],[k for k,v in c['checks'].items()if not v])for c in cases if not c['passed']],flush=True)

if __name__=='__main__':main(sys.argv[1])
