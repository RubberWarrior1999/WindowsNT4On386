from v56_common import *

def main(name):
    f=OUT/name;m=read(OUT/(name+'-result.json'));p=f/'V56PNT.BIN';assert sha(p)==m['journal_sha256'];raw=p.read_bytes();assert len(raw)==4096;j=struct.unpack('<1024I',raw)
    build=read(OUT/'paint-diagnostic-build-r3.json');assert m['diagnostic_exe_sha256']==build['exe_sha256'];cpu=m['CPU']
    assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    harness=dict(magic=j[0]==0x56b05a7a,complete=j[2]==0x56b0d00d,no_setup_errors=j[1]==0,TID=j[3]!=0,two_windows=j[4]==2,
        runtime_completed=m['diagnostic_completed']and m['final_state'][2]==0x43b0d00d)
    windows=[]
    for k in range(2):
        h=list(j[16+k*24:16+k*24+24]);c=list(j[768+k*32:800+k*32]);samples=[list(j[128+k*256+n*8:136+k*256+n*8])for n in range(16)]
        windows.append(dict(index=k,background_redraw_control=bool(k),header=h,callback_raw=c,loop_samples=samples,
            class_atom=h[1],HWND=h[2],create_LastError=h[3],visible=bool(h[5]),timer_id=h[6],
            ordinary_WM_PAINT_deliveries=h[7],ordinary_BeginPaint_nonnull=h[8],ordinary_BeginPaint_null=h[9],
            after_forced_WM_PAINT_deliveries=h[11],after_forced_BeginPaint_nonnull=h[12],forced_own_message_delivered=h[11]>h[7],
            GetDC_handle=h[13],GetDC_LastError=h[14],GetDC_pixel=h[15],cleanup=dict(timer_killed=bool(h[17]),window_destroyed=bool(h[18]),class_unregistered=bool(h[19])),
            final_WM_PAINT_deliveries=c[0],last_BeginPaint_handle=c[1],last_BeginPaint_LastError=c[2],final_BeginPaint_nonnull=c[3],
            client_rect_status=c[4],client_dimensions=[c[5],c[6]],last_clip_type=c[7],last_clip_dimensions=[c[8],c[9]],
            last_FillRect=c[10],last_TextOut=c[11],last_pixel=c[12],last_EndPaint=c[13],final_BeginPaint_null=c[14],timer_messages=c[15]))
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,harness_checks=harness,harness_complete=all(harness.values()),windows=windows,
        journal_sha256=sha(p),protocol_sha256=sha(OUT/'paint-diagnostic-predeclared-r3.json'),
        original_setup_ordinary_paint_metric_pass=windows[0]['ordinary_BeginPaint_nonnull']>0,
        control_setup_ordinary_paint_metric_pass=windows[1]['ordinary_BeginPaint_nonnull']>0,
        prior_sync_desktop_full_profile_still_failed=True,LastError_on_success_not_interpreted_as_failure=True,
        GetPixel_or_clip_results_not_assumed_physical_screen_or_visible_host_rendering=True,
        no_optimization_loaded_no_integrated_stability_certificate=True))
    print('Paint diagnostic harness:',all(harness.values()),'; windows:',[(w['ordinary_WM_PAINT_deliveries'],w['ordinary_BeginPaint_nonnull'],w['ordinary_BeginPaint_null'],w['forced_own_message_delivered'],w['GetDC_handle'],w['last_clip_type'])for w in windows],flush=True)

if __name__=='__main__':main(sys.argv[1])
