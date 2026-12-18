from v57_common import *
import ast,subprocess


def main():
    compact=read(OUT/'AddLarge-pop-PIT/measurement/r1-analysis.json')
    assert compact['passed_integrity']and all(c['whole_service_fixture_saving_gate_passed']for c in compact['cells'])
    source=(ROOT/'AddLarge_pop_PIT_v57.py').read_text().replace('AddLarge-pop-PIT','AddLarge-same-size-PIT')
    old="bodies=[(OUT/'AddLarge-pop'/n).read_bytes()for n in ['original.bin','candidate.bin']]"
    assert source.count(old)==1
    source=source.replace(old,"bodies=[(OUT/'AddLarge-pop/original.bin').read_bytes(),(OUT/'AddLarge-same-size/candidate.bin').read_bytes()]")
    source=source.replace('len(bodies[1])==43','len(bodies[1])==49')
    assert source.count('mov ecx,43;')==1;source=source.replace('mov ecx,43;','mov ecx,49;')
    source=source.replace('Complete49/43byte','Complete49/49byte').replace('versus new POP epilogue','versus same-size POP epilogue')
    put(ROOT/'AddLarge_same_size_PIT_v57.py',source.encode())
    source=(ROOT/'analyze_AddLarge_pop_PIT_v57.py').read_text().replace('AddLarge-pop-PIT','AddLarge-same-size-PIT')
    put(ROOT/'analyze_AddLarge_same_size_PIT_v57.py',source.encode())
    source=(ROOT/'run_AddLarge_pop_PIT_v57.py').read_text().replace('AddLarge-pop-PIT','AddLarge-same-size-PIT').replace('AddLarge_pop_PIT','AddLarge_same_size_PIT')
    source=source.replace("read(OUT/'prefix-TF-resource-wait.json')['state']=='COMPLETED'","read(OUT/'AddLarge-pop-DB-resource-wait.json')['state'] not in ['WAITING_RESOURCE','STARTING','RUNNING','SEALING_CLOSED_WORK','ANALYZING_CLOSED_COHORT']")
    source=source.replace("glob('*-resource-wait.json')","glob('*-resource-wait*.json')").replace('mutable(status,','publish(status,')
    anchor='import psutil,subprocess,time\n';assert source.count(anchor)==1
    source=source.replace(anchor,anchor+'''

def publish(name,value):
    for attempt in range(6):
        try:mutable(name,value);return
        except PermissionError:
            if attempt==5:raise
            time.sleep(.1*(attempt+1))
''')
    ast.parse(source);put(ROOT/'run_AddLarge_same_size_PIT_v57.py',source.encode())
    for kind in ['qualification','measurement']:
        result=subprocess.run([sys.executable,'-B','AddLarge_same_size_PIT_v57.py','build',kind],cwd=ROOT,capture_output=True)
        put(OUT/'AddLarge-same-size-PIT'/(kind+'-build.txt'),result.stdout+result.stderr)
        assert result.returncode==0,result.stderr.decode(errors='replace')
    emit('AddLarge-same-size/PIT-derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        positive_compact43_measurement_sha256=sha(OUT/'AddLarge-pop-PIT/measurement/r1-analysis.json'),
        original43_campaign_not_replayed=True,conditional_preparation_gate_now_satisfied=True,
        manifest_sha256=sha(OUT/'AddLarge-same-size/compositional-manifest.json'),
        builder_sha256=sha(ROOT/'AddLarge_same_size_PIT_v57.py'),analyzer_sha256=sha(ROOT/'analyze_AddLarge_same_size_PIT_v57.py'),coordinator_sha256=sha(ROOT/'run_AddLarge_same_size_PIT_v57.py'),
        qualification8_then384_new_measurement_rows=True,new_49byte_candidate_instead_of43=True,
        no_NT4_disks_patch_or_admission=True,no_coordinator_started=True))
    print('Same-size AddLarge49 new PIT8-to-384 prepared after positive compact43; no coordinator started',flush=True)


if __name__=='__main__':main()
