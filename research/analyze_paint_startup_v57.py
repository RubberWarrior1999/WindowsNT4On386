from v57_common import *


def main(name):
    f=OUT/name;m=read(OUT/(name+'-result.json'));p=f/'V57PNT4.BIN';assert sha(p)==m['journal_sha256'];raw=p.read_bytes();assert len(raw)==8192;j=struct.unpack('<2048I',raw)
    plan=read(OUT/'paint-startup-predeclared.json');assert m['diagnostic_exe_sha256']==plan['exe_sha256']
    cpu=m['CPU'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    checks=dict(magic=j[0]==0x57a15a7a,complete=j[2]==0x57a1d00d,TID=j[3]!=0,no_setup_errors=(j[1]&15)==0,
        runtime_complete=m['diagnostic_completed']and m['final_state'][2]in[0x43b0bad0,0x43b0d00d],cleanup=all(j[k]for k in[28,29,30]))
    hidden_startup=(j[6]&1)!=0 and j[7]==0
    before=dict(visible=bool(j[15]),paint_entries=j[22],nonnull_BeginPaint=j[20],null_BeginPaint=j[21],timers=j[23],callbacks=list(j[1360:1376]),
        loop_samples=[list(j[128+n*8:136+n*8])for n in range(64)])
    after=dict(visible=bool(j[18]),paint_entries=j[26]-j[22],nonnull_BeginPaint=j[24]-j[20],null_BeginPaint=j[25]-j[21],timers=j[27]-j[23],callbacks=list(j[1400:1416]),
        loop_samples=[list(j[640+n*8:648+n*8])for n in range(64)])
    correction=after['visible']and after['nonnull_BeginPaint']>0 and after['timers']>0 and j[1]==0
    startup_confirmed=all(checks.values())and hidden_startup and not before['visible']and before['paint_entries']==0 and before['null_BeginPaint']==0 and correction
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,checks=checks,harness_complete=all(checks.values()),
        raw_error_bits=j[1],startup=dict(cb=j[8],sizeof_header=j[5],flags=j[6],show_mode=j[7],STARTF_USESHOWWINDOW_SW_HIDE=hidden_startup),
        first_ShowWindow_return=j[14],second_ShowWindow_return=j[17],
        ShowWindow_return_is_previous_visibility_not_success=True,before=before,after=after,
        corrected_original_paint_and_timer_metric_pass=correction,same_window_class_thread_before_after_startup_cause_confirmed=startup_confirmed,
        guest_phase_seconds={30:((j[41]-j[40])&0xffffffff)/1000,31:((j[43]-j[42])&0xffffffff)/1000},
        no_A_B_performance_or_physical_screen_claim=True,prior_v56_global_failure_preserved=True,
        host_private_desktop_not_interactive=True,no_system_binary_patch=True,
        journal_sha256=sha(p),protocol_sha256=sha(OUT/'paint-startup-predeclared.json'),
        parent_launch_binding_sha256=sha(OUT/'paint/startup-launch-binding.json'),execution_metadata_correction_sha256=sha(OUT/'paint-startup-execution-metadata-correction.json')))
    print('Startup-control complete:',all(checks.values()),'; first-visible',before['visible'],'paint',before['paint_entries'],'; second-visible',after['visible'],'paint',after['paint_entries'],'; corrected metric',correction,'; cause confirmed',startup_confirmed,flush=True)


if __name__=='__main__':main(sys.argv[1])
