"""Reuse the validated V44Lab disk in an independent 60-minute cohort."""
from v45_common import *
import build_session_v44 as previous,inspect,shutil,subprocess

def main():
    lab=OUT/'stability-lab';lab.mkdir(exist_ok=True)
    source=(ROOT/'session_probe_v44.c').read_text().replace('(first?60000:900000)','(first?60000:4200000)').replace('now-start<300000','now-start<3600000')
    source=source.replace('journal[31]=now-start;save44', 'journal[31]=now-start;journal[60]=journal[31]>=900000;journal[61]=journal[31]>=1800000;journal[62]=journal[31]>=3600000;save44')
    source=source.replace('journal[31]=GetTickCount()-start;journal[1]', 'journal[31]=GetTickCount()-start;journal[60]=journal[31]>=900000;journal[61]=journal[31]>=1800000;journal[62]=journal[31]>=3600000;journal[1]')
    # Request the Winlogon shutdown protocol rather than treating a native
    # NtShutdownSystem return as a certified clean shutdown.
    source=source.replace('return shut(0);', '{typedef BOOL(WINAPI*shutdown_gui_t)(LPSTR,LPSTR,DWORD,BOOL,BOOL);shutdown_gui_t request=(shutdown_gui_t)GetProcAddress(a,"InitiateSystemShutdownA");if(!request)return 0x45008105;S[90]=0x45005001;S[91]=request(0,0,0,FALSE,FALSE);S[92]=S[91]?0:GetLastError();return S[91]?0:S[92];}')
    put(ROOT/'session_probe_v45.c',source.encode())
    code=inspect.getsource(previous.main)
    code=code.replace("OUT/'session-lab-r4-contract.json'","OUT/'stability-lab-contract.json'").replace("'session-lab-r4'","'stability-lab'").replace("ROOT/'session_probe_v44.c'","ROOT/'session_probe_v45.c'")
    code=code.replace("OUT/'sources'","REF/'sources'").replace("OUT/'component-lab-r3'","REF/'component-lab-r3'").replace('desktop_test_guest_ms=300000','desktop_test_guest_ms=3600000')
    scope=dict(previous.__dict__,OUT=OUT,REF=REF,emit=emit);exec(compile(code,'<v45 session compiler>','exec'),scope);scope['main']()
    seed=REF/'windows/am386-dx40-performance-v44-B10/vm';folder=OUT/'stability';vm=folder/'vm';assert not vm.exists();shutil.copytree(seed,vm)
    from inspect_installed_boot import FAT16
    import run_selector_v40 as install
    for name in ['U43LAB.EXE','DESK44.EXE']:
        install.prep.VM=vm;install.prep.put_guest(vm/'disk-cas-lab.img','/WINNT/SYSTEM32/'+name,(lab/name).read_bytes())
    compact=subprocess.run(['compact.exe','/C','/I','/Q',str(vm/'disk-cas-lab.img'),str(vm/'ntfs-secondary.img')],capture_output=True);put(folder/'compression.log',compact.stdout+compact.stderr)
    for name in ['profile-targets44.txt','profile-targets44.json']:
        put(folder/name,(seed.parent/name).read_bytes())
    emit('stability-prepared.json',dict(seed=str(seed),seed_core_hashes=read(REF/'normal-session-r4-results.json')['image_hashes'],source_state_reused_without_write=True,duration_guest_ms=3600000,milestones_guest_ms=[900000,1800000,3600000],independent_cold_boots=False,GUI_shutdown_requested_at_end=True,new_optimizations_installed=False,VM=str(vm)))
    print('V45 independent stability cohort prepared',flush=True)

if __name__=='__main__':main()
