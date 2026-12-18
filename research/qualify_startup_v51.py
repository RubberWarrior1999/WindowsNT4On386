"""A diskless pinned ROM checks current launch/RAM capture before another Windows run."""
from v51_common import *
from storage_v51 import preflight,lower_own_priority
import subprocess,time
import calibrate_direct_cpu_v40 as runtime
def main():
    lower_own_priority();budget=preflight(2_000_000,large=False)
    assert not(OUT/'active-vm.lock').exists()
    runner=PREV/'observer-ROM-package-r1/rf50_observer_run.py';exe=ROOT/'performance-v49/observer-r2/86Box.exe';folder=OUT/'startup-ROM-control-r1'
    env={k:v for k,v in os.environ.items()if not k.startswith(('NT4_PROFILE_','NT4_UD43_','NT4_V48_','NT4_V49_','NT4_V50_','NT4_V51_'))}
    env['PATH']=str(runtime.p.APP)+';'+str(runtime.p.DEPS/'bin')+';'+env.get('PATH','');env['QT_QPA_PLATFORM_PLUGIN_PATH']=str(runtime.p.APP/'plugins/platforms')
    start=time.monotonic()
    result=subprocess.run([sys.executable,str(runner),'--exe',str(exe),'--out',str(folder),'--timeout','120'],
        env=env,capture_output=True,timeout=150,creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    put(OUT/'startup-ROM-control-r1-console.txt',result.stdout+result.stderr)
    passed=False;records=None
    if result.returncode==0:
        records=read(folder/'result.json');assert records['marker']=='0x4800f00d'
        expected=read(PREV/'observer-ROM-control-r2/result.json')['records'];assert records['records']==expected;passed=True
    emit('startup-ROM-control-r1-analysis.json',dict(passed=passed,returncode=result.returncode,
        elapsed_host_seconds=time.monotonic()-start,exe_sha256=sha(exe),runner_sha256=sha(runner),
        result=records,preflight=budget,Windows_or_disks_used=False,large_RAM_dump_created=False,
        current_runtime_17_architectural_records_match=passed,
        decision='If passed, diagnose the failed first Windows RAM sample as startup/configuration rather than changing guest instruction semantics',
        full_emulator_or_SEH_qualification_not_implied=True))
    print('Diskless startup/RAM control passed:',passed,flush=True)
if __name__=='__main__':main()
