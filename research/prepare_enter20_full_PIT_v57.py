"""New active-helper comparison; old campaigns remain untouched."""
from v57_common import *
import ast,subprocess


def main():
    assert read(OUT/'context-enter20/scalar-byte-summary.json')['paired_inputs']==320
    source=(ROOT/'zero23_full_PIT_v57.py').read_text().replace('context-zero23','context-enter20')
    source=source.replace('versus staged zero20 helper','versus staged ENTER20 helper')
    source=source.replace('Diskless paged whole private CAS service fixture','Diskless paged whole PrepareWrite fixture')
    put(ROOT/'enter20_full_PIT_v57.py',source.encode())
    source=(ROOT/'analyze_zero23_full_PIT_v57.py').read_text().replace('context-zero23','context-enter20')
    put(ROOT/'analyze_enter20_full_PIT_v57.py',source.encode())
    source=(ROOT/'run_zero23_full_PIT_v57.py').read_text().replace('context-zero23','context-enter20').replace('zero23-PIT-resource-wait','enter20-PIT-resource-wait').replace('zero23_full_PIT','enter20_full_PIT')
    old="assert read(OUT/'zero20-DB-resource-wait.json')['state']=='COMPLETED'"
    assert source.count(old)==1
    source=source.replace(old,"assert read(OUT/'MDL-generation-resource-wait.json')['state'] not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']")
    old="latest=datetime.fromisoformat(read(OUT/'paint-regression-execution-plan.json')['latest_start_UTC'])"
    assert source.count(old)==1
    source=source.replace(old,"latest=datetime.fromisoformat('2026-12-11T00:37:50+00:00')")
    source=source.replace("glob('*-resource-wait.json')","glob('*-resource-wait*.json')")
    source=source.replace('mutable(status,','publish(status,')
    anchor='import subprocess,psutil,time\n';assert source.count(anchor)==1
    helper='''\n\ndef publish(name,value):
    for attempt in range(6):
        try:mutable(name,value);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))
'''
    source=source.replace(anchor,anchor+helper)
    ast.parse(source);put(ROOT/'run_enter20_full_PIT_v57.py',source.encode())
    for kind in ['qualification','measurement']:
        result=subprocess.run([sys.executable,'-B','enter20_full_PIT_v57.py','build',kind],cwd=ROOT,capture_output=True)
        put(OUT/'context-enter20-PIT'/(kind+'-build.txt'),result.stdout+result.stderr)
        assert result.returncode==0,result.stderr.decode(errors='replace')
    emit('context-enter20/PIT-derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        builder_sha256=sha(ROOT/'enter20_full_PIT_v57.py'),analyzer_sha256=sha(ROOT/'analyze_enter20_full_PIT_v57.py'),coordinator_sha256=sha(ROOT/'run_enter20_full_PIT_v57.py'),
        candidate_sha256=sha(OUT/'context-enter20/candidate-helper.bin'),
        predecessor='Collect/review current MDL bank, then only one new coordinator if latest-start window remains',
        new_hypothesis='Same529byte ENTER0/moved-setup/20zero helper preserves original CALLnext residue and suffix; measure full normal helper cost instead of assuming nominal clocks',
        qualification2rows_before384measurement_rows=True,old_zero20_zero23_PIT_campaigns_not_replayed=True,
        flat32_stack_successful_fixture_only=True,
        explicit_exclusion='No ENTER bounded-stack/fault or actual NT4 CPL0/KD/NMI certificate, no system integration',
        no_coordinator_started=True))
    print('New ENTER20 full-helper PIT2-to-384 prepared; current MDL coordinator unchanged; no guest launched',flush=True)


if __name__=='__main__':main()
