"""Recover failed path setup only; original CPL0 cases never executed."""
from v58_common import *
from build_guest_v58 import build


def main():
    previous=read(OUT/'kernel-prefix-mode0386-r1-analysis.json');header=previous['loader_header']
    assert header[10]==0 and header[11]==3 and header[14]==2 and header[15]==0
    assert previous['kernel_header']==[0]*32 and previous['total_events']==0
    review=dict(time_UTC=utcnow(),failed_cohort='kernel-prefix-mode0386-r1',failed_analysis_sha256=sha(OUT/'kernel-prefix-mode0386-r1-analysis.json'),
        classification='SCM returned ERROR_PATH_NOT_FOUND before any kernel journal or prefix case; hardcodedC drive cannot be assumed to be SystemRoot.',
        escaped_binary_path_verified_single_backslashes=True,no_prefix_case_accepted_or_replayed=True,
        correction='Use GetSystemDirectoryA and verify the owned SYS file exists before CreateService/StartService. Record actual path and status.',
        private_test_driver_bytes_unchanged=True,criteria_not_relaxed=True)
    emit('kernel-prefix-probe-r3/loader-r1-path-failure-review.json',review)
    original=(ROOT/'kernel_prefix_loader_v58.c').read_text();source=original
    source=source.replace('static DWORD L58[16448];static volatile DWORD*S58;','static DWORD L58[16448];static volatile DWORD*S58;static char DriverPath58[260];')
    anchor=' service=CreateServiceA(manager,';assert source.count(anchor)==1
    setup=''' DWORD chars58=GetSystemDirectoryA(DriverPath58,220);L58[24]=chars58;
 if(!chars58||chars58>220){L58[1]|=256;L58[26]=GetLastError();goto finish;}
 if(DriverPath58[chars58-1]!='\\\\')DriverPath58[chars58++]='\\\\';
 const char*tail58=DRIVER_BASENAME58;for(DWORD k=0;;k++){DriverPath58[chars58+k]=tail58[k];if(!tail58[k])break;}
 L58[25]=GetFileAttributesA(DriverPath58);L58[26]=GetLastError();
 for(DWORD k=0;k<127&&DriverPath58[k];k++)((BYTE*)(L58+32))[k]=(BYTE)DriverPath58[k];
 if(L58[25]==INVALID_FILE_ATTRIBUTES){L58[1]|=512;goto finish;}
'''
    source=source.replace(anchor,setup+anchor).replace('DRIVER_PATH58','DriverPath58')
    assert source!=original;put(ROOT/'kernel_prefix_loader_r2_v58.c',source.encode())
    parent=read(OUT/'kernel-prefix-probe-r3/predeclared.json');records=[]
    for old in parent['records']:
        mode=old['mode'];assert sha(ROOT/old['driver'])==old['driver_sha256']
        macros={'PROBE_MODE58':str(mode),'LOADER_JOURNAL58':json.dumps('C:\\V58KL'+str(mode)+'.BIN'),
            'KERNEL_JOURNAL58':json.dumps('C:\\V58KN'+str(mode)+'.BIN'),'SERVICE_NAME58':json.dumps('V58PrefixProbeR2M'+str(mode)),
            'DRIVER_BASENAME58':json.dumps('V58KN'+str(mode)+'.SYS')}
        prefix=''.join('#define '+key+' '+value+'\n'for key,value in macros.items())
        path=ROOT/('kernel_prefix_loader_mode'+str(mode)+'_r2_v58.c');put(path,(prefix+source).encode())
        folder=OUT/'kernel-prefix-probe-r3'/('mode'+str(mode))/'loader-r2-lab';result=build(path,folder)
        spec=dict(old);spec.update(loader_lab=str(folder.relative_to(OUT)),loader_sha256=result['exe_sha256'],loader_source_sha256=sha(path),
            actual_system_directory_resolved_at_runtime=True,owned_SYS_presence_checked_before_service_creation=True)
        records.append(spec)
    updated=dict(parent);updated.update(time_UTC=utcnow(),records=records,loader_r1_failure_review_sha256=sha(OUT/'kernel-prefix-probe-r3/loader-r1-path-failure-review.json'),
        original_driver_and_units_unchanged=True,parent_protocol_sha256=sha(OUT/'kernel-prefix-probe-r3/predeclared.json'),loader_r2_source_sha256=sha(ROOT/'kernel_prefix_loader_r2_v58.c'))
    emit('kernel-prefix-probe-r3/loader-r2-predeclared.json',updated)
    analyzer=(ROOT/'analyze_kernel_prefix_probe_v58.py').read_text().replace('kernel-prefix-probe-r3/predeclared.json','kernel-prefix-probe-r3/loader-r2-predeclared.json')
    anchor="    cases=[];partition=[]";assert analyzer.count(anchor)==1
    analyzer=analyzer.replace(anchor,"    actual_path=bytes(raw[:256])[128:256].split(b'\\0',1)[0].decode('ascii',errors='replace')\n    checks.update(system_directory_resolved=0<loader[24]<=220,owned_driver_file_exists=loader[25]!=0xffffffff,driver_path_basename=actual_path.upper().endswith('\\\\V58KN'+str(mode)+'.SYS'))\n"+anchor)
    analyzer=analyzer.replace('loader_header=list(loader[:24])','loader_header=list(loader[:32]),actual_driver_path=actual_path')
    put(ROOT/'analyze_kernel_prefix_probe_r2_v58.py',analyzer.encode())
    coordinator=(ROOT/'run_post_owner_optimization_batch_v58.py').read_text()
    coordinator=coordinator.replace("OUT/'native-taskgate-owner-batch-resource-wait.json'","OUT/'post-owner-optimization-resource-wait.json'")
    coordinator=coordinator.replace("assert prior['state']=='COMPLETED'","assert prior['state']=='STOPPED_NEGATIVE_RESULT_REVIEW_NO_REPLAY';assert read(OUT/'kernel-prefix-probe-r3/loader-r1-path-failure-review.json')['no_prefix_case_accepted_or_replayed']")
    coordinator=coordinator.replace("status='post-owner-optimization-resource-wait.json'","status='post-owner-r2-optimization-resource-wait.json'")
    coordinator=coordinator.replace('kernel-prefix-probe-r3/predeclared.json','kernel-prefix-probe-r3/loader-r2-predeclared.json')
    coordinator=coordinator.replace("+'386-r1'","+'386-r2'").replace('kernel-prefix-mode0386-r1-analysis.json','kernel-prefix-mode0386-r2-analysis.json')
    coordinator=coordinator.replace('analyze_kernel_prefix_probe_v58.py','analyze_kernel_prefix_probe_r2_v58.py')
    path=ROOT/'run_post_owner_r2_optimization_batch_v58.py';put(path,coordinator.encode())
    compile(analyzer,'analyze_kernel_prefix_probe_r2_v58.py','exec');compile(coordinator,path.name,'exec')
    emit('post-owner-r2-optimization-execution-queue.json',dict(time_UTC=utcnow(),coordinator=path.name,coordinator_sha256=sha(path),
        loader_protocol_sha256=sha(OUT/'kernel-prefix-probe-r3/loader-r2-predeclared.json'),normal_cohort='kernel-prefix-mode0386-r2',
        parent_coordinator_finished=True,no_coordinator_started=True,only_failed_setup_recovered_and_unexecuted_remaining_jobs=True,
        accepted_native_MDL_taskgate_TF_AV_PIT_proofs_not_replayed=True,deadline_unchanged=read(OUT/'session.json')['deadline_UTC']))
    print('CPL0 loader r2 uses actual SystemDirectory,checks SYS and records path;drivers unchanged;failed setup only recovered;future single coordinator prepared',flush=True)


if __name__=='__main__':main()
