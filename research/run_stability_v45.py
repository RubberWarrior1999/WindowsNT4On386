"""Continuous 15/30/60-minute milestones, not three independent experiments."""
from v45_common import *
import runtime_session_v44 as prior,read_targets_v44 as live,runtime_component_v44 as cohort

def main():
    folder=OUT/'stability';vm=folder/'vm';lab=OUT/'stability-lab';before=prior.hashes(vm);assert not (folder/'reports/longrun').exists()
    os.environ['NT4_PROFILE_V32_CFG']=str(folder/'profile-targets44.txt');os.environ['NT4_UD43_OUTPUT']=str(folder/'ud45');os.environ['NT4_UD43_PHASE']='69000000';os.environ['NT4_ACTIVE_WORKLOAD_META']=str(lab/'workload.json');cohort.old.previous.old.LAB=lab
    launch=live.setup_windows(vm,folder,prior.SessionReader);sys.argv=[sys.argv[0],'longrun','5400']
    # A completed probe is recorded independently of shutdown observations.
    # Never infer clean storage merely from an idle HLT PC.
    def stop(r):
        s=r.get('V43',[])
        return len(s)>383 and s[129]==0x44de5ddd and s[159]>=3600000 and r.get('shutdown_observation44',{}).get('stable_halt_after_request',False)
    launch(vm_dir=vm,summary_fn=cohort.old.summary,first_capture_seconds=30,post_logon_seconds=5400,stop_when=stop,cpu_label='Am386-v45-continuous-stability')
    r=read(folder/'reports/longrun/result.json');after=prior.hashes(vm);assert before==after
    s=r.get('V43',[0]*384);j=s[128:384];emit('stability-result.json',dict(result=str(folder/'reports/longrun/result.json'),journal=j,image_hashes_before=before,image_hashes_persist=True,milestones=[bool(j[n])for n in [60,61,62]],full_VB_applications_certified=False,clean_shutdown_certified=False,Winlogon_shutdown_accepted=s[91]==1))

if __name__=='__main__':main()
