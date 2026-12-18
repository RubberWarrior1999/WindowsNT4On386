"""Repair asynchronous test instrumentation, preserving every accepted case."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
import subprocess


def symbols(folder,image):
    result={}
    for line in(folder/'symbols.txt').read_text().splitlines():
        t=line.split()
        if len(t)==3:result[t[2]]=int(t[0],16)-image.OPTIONAL_HEADER.ImageBase
    return result


def stores(spec,folder):
    image=pe((ROOT/spec['driver']).read_bytes());sy=symbols(folder,image)
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;address=image.OPTIONAL_HEADER.ImageBase+sy['_Active58']
    instructions=list(md.disasm(image.get_data(spec['entry_RVA'],spec['payload_RVA']-spec['entry_RVA']),spec['entry_RVA']))
    return [dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,
        immediate=i.operands[1].imm if len(i.operands)>1 and i.operands[1].type==X86_OP_IMM else None)
        for i in instructions if i.mnemonic=='mov'and i.operands[0].type==X86_OP_MEM and i.operands[0].mem.disp==address]


def main():
    normal=read(OUT/'kernel-prefix-mode0386-r2-analysis.json');assert normal['passed']
    previous=read(OUT/'kernel-prefix-probe-r3/loader-r2-predeclared.json')
    old_stores=stores(previous['records'][1],OUT/'kernel-prefix-probe-r3/mode1');assert not any(r['immediate']==1 for r in old_stores)
    runtime=read(OUT/'kernel-prefix-mode1386-r2/reports/run/result.json');assert runtime['bugcheck'][:2]==['0x1e','0x80000004']
    emit('kernel-prefix-probe-r3/TF-original-control-instrumentation-review.json',dict(time_UTC=utcnow(),
        runtime_sha256=sha(OUT/'kernel-prefix-mode1386-r2/reports/run/result.json'),bugcheck=runtime['bugcheck'],
        failure_in_original_version_before_first_prefix_instruction=True,no_TF_case_accepted=True,
        binary_DriverEntry_Active_stores=old_stores,activation_store_1_absent=True,
        explanation='GCC removed nonvolatile activation store across the asm callback boundary. Handler reads zero and returns ContinueSearch; native NT4 correctly treats the original-code #DB as unhandled.',
        criteria_and_prefix_units_unchanged=True,normal6_and_EA8_384_accepted_not_replayed=True))
    source=(ROOT/'kernel_prefix_probe_v58.c').read_text()
    assert source.count('static DWORD J58[16384],')==1
    source=source.replace('static DWORD J58[16384],','static volatile DWORD J58[16384],')
    source=source.replace('static DWORD Snapshot58[32];','static volatile DWORD Snapshot58[32];')
    source=source.replace('&io,J58,sizeof(J58)','&io,(void*)J58,sizeof(J58)')
    assert source.count("'V','5','8','K','N'")==1
    source=source.replace("'V','5','8','K','N'","'V','5','8','K','A'")
    put(ROOT/'kernel_prefix_probe_async_v58.c',source.encode())
    loader=(ROOT/'kernel_prefix_loader_r2_v58.c').read_text()
    loader=loader.replace('SC_MANAGER_CREATE_SERVICE);','SC_MANAGER_CREATE_SERVICE|SC_MANAGER_CONNECT);')
    anchor=' DWORD chars58=GetSystemDirectoryA';assert loader.count(anchor)==1
    cleanup=''' SC_HANDLE previous58=OpenServiceA(manager,"V58PrefixProbeR2M1",SERVICE_QUERY_STATUS|DELETE);
 if(previous58){SERVICE_STATUS old58;L58[27]=1;L58[28]=QueryServiceStatus(previous58,&old58);L58[29]=L58[28]?old58.dwCurrentState:0;
  if(!L58[28]||L58[29]!=SERVICE_STOPPED){L58[1]|=1024;CloseServiceHandle(previous58);goto finish;}
  L58[30]=DeleteService(previous58);L58[31]=GetLastError();CloseServiceHandle(previous58);if(!L58[30]){L58[1]|=2048;goto finish;}
 }else{L58[31]=GetLastError();if(L58[31]!=ERROR_SERVICE_DOES_NOT_EXIST){L58[1]|=4096;goto finish;}}
'''
    loader=loader.replace(anchor,cleanup+anchor)
    put(ROOT/'kernel_prefix_loader_async_v58.c',loader.encode())
    builder=(ROOT/'prepare_kernel_prefix_probe_v58.py').read_text()
    builder=builder.replace('kernel-prefix-probe-r3','kernel-prefix-probe-async-r1')
    builder=builder.replace('kernel_prefix_probe_v58.c','kernel_prefix_probe_async_v58.c')
    builder=builder.replace('kernel_prefix_loader_v58.c','kernel_prefix_loader_async_v58.c')
    builder=builder.replace('for mode in range(3):','for mode in [1,2]:')
    builder=builder.replace("('V58KN'+str(mode)+'.SYS')","('V58KA'+str(mode)+'.SYS')")
    begin=builder.index('        macros=[');end=builder.index('        loader=ROOT',begin)
    macros='''        macros=['#define PROBE_MODE58 '+str(mode),
            '#define LOADER_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58AL'+str(mode)+'.BIN'),
            '#define KERNEL_JOURNAL58 '+json.dumps('C:'+chr(92)+'V58KA'+str(mode)+'.BIN'),
            '#define SERVICE_NAME58 '+json.dumps('V58PrefixAsyncR1M'+str(mode)),
            '#define DRIVER_BASENAME58 '+json.dumps(driver.name)]
'''
    builder=builder[:begin]+macros+builder[end:]
    builder=builder.replace('kernel_prefix_loader_mode','kernel_prefix_loader_async_mode')
    builder=builder.replace("source=str(driver.relative_to(OUT))","source=str(driver.resolve())")
    builder=builder.replace("journal='V58KL'","journal='V58AL'")
    builder=builder.replace('normal6,TF6,BP6','TF6,BP6;normal6reference reused')
    path=ROOT/'build_kernel_prefix_async_v58.py';put(path,builder.encode())
    completed=subprocess.run([sys.executable,'-B',str(path)],cwd=ROOT,capture_output=True)
    put(OUT/'kernel-prefix-probe-async-r1/build-console.txt',completed.stdout+completed.stderr);assert completed.returncode==0,completed.stderr.decode(errors='replace')[-2500:]
    plan=read(OUT/'kernel-prefix-probe-async-r1/predeclared.json');qualified=[]
    for spec in plan['records']:
        assert spec['mode']in [1,2]
        generated=stores(spec,OUT/'kernel-prefix-probe-async-r1'/('mode'+str(spec['mode'])))
        assert any(r['immediate']==1 for r in generated)and any(r['immediate']==0 for r in generated)
        if spec['mode']==1:assert spec['unit_sha256']==previous['records'][1]['unit_sha256']
        if spec['mode']==2:assert spec['unit_sha256']==previous['records'][2]['unit_sha256']
        qualified.append(dict(mode=spec['mode'],driver_sha256=spec['driver_sha256'],activation_stores=generated))
    analyzer=(ROOT/'analyze_kernel_prefix_probe_r2_v58.py').read_text()
    analyzer=analyzer.replace('kernel-prefix-probe-r3/loader-r2-predeclared.json','kernel-prefix-probe-async-r1/predeclared.json')
    analyzer=analyzer.replace("spec=plan['records'][mode]","spec=next(r for r in plan['records']if r['mode']==mode)")
    analyzer=analyzer.replace('V58KN','V58KA')
    put(ROOT/'analyze_kernel_prefix_async_v58.py',analyzer.encode())
    emit('kernel-prefix-probe-async-r1/compiled-callback-qualification.json',dict(time_UTC=utcnow(),preparer_sha256=sha(Path(__file__)),passed=True,
        rows=qualified,normal6_reused_sha256=sha(OUT/'kernel-prefix-mode0386-r2-analysis.json'),
        failed_control_review_sha256=sha(OUT/'kernel-prefix-probe-r3/TF-original-control-instrumentation-review.json'),
        driver_units_identical_to_original_predeclared_versions=True,actual_activation_1_and_reset_0_stores_verified=True,
        only_owned_stopped_service_V58PrefixProbeR2M1_cleanup_permitted=True,no_service_stop_or_restart_called=True,
        BP6_before_TF6_to_qualify_callback_path=True,no_native_coordinator_started=True))
    print('Async probe driver fix compiled:volatile callback state,activation1/reset0 verified in both binaries;normal controls reused, BP6 thenTF6 prepared',flush=True)


if __name__=='__main__':main()
