"""Small independent ROM control; no Windows disks or RAM dumps are created."""
from v50_common import *
from storage_v50 import preflight
import subprocess


def main():
    budget=preflight(3_000_000)
    host=read(OUT/'observer-host-qualification.json');build=read(OUT/'observer-build.json')
    assert host['passed'] and host['flags_source_sha256']==build['flags_getter_source_sha256']
    package=OUT/'observer-ROM-package-r1'
    source=PREV/'RF-standalone-r2'
    for file in [source/'rf49_run.py']+list((source/'templates/extended/am386-dx40').rglob('*')):
        if file.is_file():put(package/file.relative_to(source),file.read_bytes())
    runner=(source/'rf49_run.py').read_text().replace("os.environ.pop('QT_QPA_PLATFORM_PLUGIN_PATH',None)","pass # retain the explicitly provided local emulator runtime plugin directory")
    put(package/'rf50_observer_run.py',runner.encode())
    put(package/'targets.txt',b'10000 4 5 2 32 66b81000\n')
    results=[]
    for label,exe in [('control',PREV/'observer-r2/86Box.exe'),('v50',OUT/'observer-r1/86Box.exe')]:
        folder=OUT/('observer-ROM-'+label+'-r2')
        trace=OUT/('observer-ROM-'+label+'-events-r2.jsonl')
        debit=OUT/('observer-ROM-'+label+'-debits-r2.jsonl')
        import calibrate_direct_cpu_v40 as runtime
        env=dict(os.environ,NT4_V49_TRACE=str(trace),NT4_V49_TARGETS=str(package/'targets.txt'),NT4_V50_DEBITS=str(debit),
                 PATH=str(runtime.p.APP)+';'+str(runtime.p.DEPS/'bin')+';'+os.environ.get('PATH',''),
                 QT_QPA_PLATFORM_PLUGIN_PATH=str(runtime.p.APP/'plugins/platforms'))
        if not folder.exists():
            result=subprocess.run([sys.executable,str(package/'rf50_observer_run.py'),'--exe',str(exe),
                  '--out',str(folder),'--timeout','60'],env=env,capture_output=True,timeout=80,
                  creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
            put(OUT/('observer-ROM-'+label+'-console-r2.txt'),result.stdout+result.stderr)
            assert result.returncode==0,(label,result.stderr[-2000:])
        result=read(folder/'result.json')
        assert result['marker']=='0x4800f00d'
        events=[json.loads(line)for line in trace.read_text().splitlines()]
        assert len(events)==1 and events[0]['pc']==0x10000 and events[0]['fault']==0
        results.append(dict(label=label,exe_sha256=sha(exe),result=result,
                            result_sha256=sha(folder/'result.json'),events=events,trace_sha256=sha(trace)))
    assert results[0]['result']['records']==results[1]['result']['records']
    event=results[1]['events'][0]
    assert event['flags_before']==event['flags_after']
    emit('observer-ROM-qualification.json',dict(passed=True,preflight=budget,results=results,
         equal_17_architectural_records=True,synthetic_MOV_flags_preserved=True,
         host_flag_cases=40000,Windows_or_guest_disks_used=False,RAM_dumps_created=0,
         normal_flag_capture_scoped_qualification=True,
         PIT_timing_or_full_instruction_debit_replay_qualified=False,
         effective_scheduler_switch_IRQ_DPC_qualified=False,measurement_correction_authorized_by_results=False,
         scope='Host passive getter/debit-core fixtures plus two synthetic ROM boots. Not a whole emulator, JIT or Windows timing certificate.'))
    print('v50 observer ROM control PASS: 17 records unchanged; MOV flags unchanged; timing correction remains unqualified',flush=True)


if __name__=='__main__':main()
