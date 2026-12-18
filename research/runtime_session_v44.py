"""Two independent cold boots of a private normal-logon experiment."""
from v44_common import *
import runtime_component_v44 as cohort,read_targets_v44 as live
from inspect_installed_boot import FAT16
import subprocess

class SessionReader(live.TargetReader):
    def __init__(self):
        super().__init__()
        listing=subprocess.run([str(live.runtime.prof.DEPS/'bin/nm.exe'),'-an','--defined-only',str(self.exe)],capture_output=True,text=True,check=True).stdout
        symbols={s[2]:int(s[0],16)-self.image_base for line in listing.splitlines() if len(s:=line.split())==3}
        self.events=symbols['cpu_events'];self.state=symbols['cpu_state'];self.last_halt=None;self.streak=0
    def additional_snapshot(self,handle,base,result):
        super().additional_snapshot(handle,base,result)
        readmem=lambda at,n:live.runtime.prof.helper.probe.read(handle,at,n)
        halted=struct.unpack('<i',readmem(base+self.events+28,4))[0];pc=struct.unpack('<I',readmem(base+self.state+68,4))[0]
        s=result.get('V43',[]);returned_success=len(s)>88 and s[80]in[0x44d5bad0,0x44d50002] and s[81]==0 and s[86]>0
        requested=len(s)>80 and s[80]==0x44d50001 or returned_success
        signature=(pc,halted);self.streak=self.streak+1 if requested and halted==1 and signature==self.last_halt else int(requested and halted==1);self.last_halt=signature
        result['shutdown_observation44']=dict(requested=requested,NtShutdownSystem_returned_success=returned_success,return_marker_mislabeled_by_harness=returned_success and s[80]==0x44d5bad0,model_halted=halted,model_PC=hex(pc),consecutive_same_halted_PC=self.streak,stable_halt_after_request=self.streak>=3,IF_not_measured=True,does_not_alone_certify_storage_flush=True)

def hashes(vm):
    fs=FAT16(vm/'disk-cas-lab.img')
    try:return {name:hashlib.sha256(fs.content('/WINNT/SYSTEM32/'+name)).hexdigest()for name in ['KERNEL32.DLL','NTDLL.DLL','CSRSRV.DLL','USER32.DLL','GDI32.DLL','NTOSKRNL.EXE','DESK44.EXE','U43LAB.EXE']}
    finally:fs.close()

def main():
    cohort.LAB=OUT/'session-lab-r3'
    second_only='--continue-second-boot' in sys.argv
    if second_only:
        folder=OUT/'windows/am386-dx40-performance-v44-B9';assert read(OUT/'normal-session-boot-1-observed.json')['NtShutdownSystem_returned']==0 and not (folder/'cold-boot-2').exists()
    elif '--resume-prepared' in sys.argv:
        folder=OUT/'windows/am386-dx40-performance-v44-B9';assert not (folder/'cold-boot-1').exists()
    else:
        folder=cohort.prepare('am386-dx40','9');cohort.old.previous.old.prep.put_guest(folder/'vm/disk-cas-lab.img','/WINNT/SYSTEM32/DESK44.EXE',(cohort.LAB/'DESK44.EXE').read_bytes())
    vm=folder/'vm';before=hashes(vm)
    assert before['U43LAB.EXE']==sha(cohort.LAB/'U43LAB.EXE') and before['DESK44.EXE']==sha(cohort.LAB/'DESK44.EXE')
    # Both offsets precede optional FPU fields. Bind the actual source prefix
    # and compiler ABI; no arbitrary model memory is modified.
    header=ROOT.parent/'86box-eisa-master-local/source/src/cpu/cpu.h';events=header.parent.parent/'include/86box/cpu_events.h'
    src='#include <stdint.h>\n#include <stddef.h>\n#include "'+str(events).replace('\\','/')+'"\n'+'typedef struct { uint32_t regs[8];uint8_t tag[8];void*ea_seg;uint32_t eaaddr;int flags_op;uint32_t flags_res,flags_op1,flags_op2,pc;} prefix;\n_Static_assert(offsetof(prefix,pc)==68,"pc");\n_Static_assert(offsetof(cpu_events_t,halted)==28,"halted");\n'
    put(folder/'shutdown-layout-r3.c',src.encode());env=dict(os.environ,PATH=str(live.runtime.prof.DEPS/'bin')+';'+os.environ.get('PATH',''));r=subprocess.run([str(live.runtime.prof.DEPS/'bin/gcc.exe'),'-c',str(folder/'shutdown-layout-r3.c'),'-o',str(folder/'shutdown-layout-r3.obj')],capture_output=True,env=env);put(folder/'shutdown-layout-r3.log',r.stdout+r.stderr);assert r.returncode==0,r.returncode
    put(folder/'shutdown-layout-r3.json',(json.dumps(dict(cpu_header_sha256=sha(header),events_header_sha256=sha(events),PC_offset=68,halted_offset=28,compiler_checked=True),indent=2)+'\n').encode())
    boots=[]
    for n in ([2]if second_only else [1,2]):
        boot=folder/('cold-boot-'+str(n));boot.mkdir();os.environ['NT4_PROFILE_V32_CFG']=str(folder/'profile-targets44.txt');os.environ['NT4_UD43_OUTPUT']=str(boot/'ud44');os.environ['NT4_UD43_PHASE']='69000000';os.environ['NT4_ACTIVE_WORKLOAD_META']=str(cohort.LAB/'workload.json');cohort.old.previous.old.LAB=cohort.LAB
        launch=live.setup_windows(vm,boot,SessionReader);sys.argv=[sys.argv[0],'session','1500']
        launch(vm_dir=vm,summary_fn=cohort.old.summary,first_capture_seconds=30,post_logon_seconds=1500,stop_when=lambda r:r.get('shutdown_observation44',{}).get('stable_halt_after_request',False) or (len(r.get('V43',[]))>3 and r['V43'][2]==0x43b0bad0),cpu_label='am386-dx40-session-'+str(n))
        result=read(boot/'reports/session/result.json');after=hashes(vm);assert before==after;boots.append(dict(boot=n,path=str(boot/'reports/session/result.json'),image_hashes_persist=before==after,shutdown=result.get('shutdown_observation44'),journal=result.get('V43',[0]*384)[128:384]))
        emit('normal-session-boot-'+str(n)+'.json',boots[-1])
        if not result.get('shutdown_observation44',{}).get('stable_halt_after_request'):break
    emit('normal-session-results.json',dict(boots=boots,image_hashes=before,source_VM_changed=False,private_account_only=True,full_VB_applications_certified=False,flush_and_halt_path_certificate=False))

if __name__=='__main__':main()
