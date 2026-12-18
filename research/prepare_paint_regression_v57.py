from v57_common import *
from build_guest_v57 import build

def main():
    assert read(OUT/'paint-startup-resource-wait.json')['state']=='COMPLETED'
    assert read(OUT/'paint-startup386-r1-analysis.json')['same_window_class_thread_before_after_startup_cause_confirmed']
    b=build(ROOT/'paint_regression_v57.c',OUT/'paint-regression-lab-r1');emit('paint-regression-build.json',b)
    emit('paint-regression-predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        scientific_change='Original v56 desktop-only window/callback/64-loop sequence; add second ShowWindow, preserve Paints>0/Timers>0/timer handle criterion; 3 create/destroy cycles',
        old_failed_global_sync_profile_remains_failed=True,no_replay_of_accepted_CS_or_API_subbanks=True,
        new_DIB_property='Two own 8x8 32bpp BI_RGB DIB sections: FillRect64 pixels, SetPixel exact location/color, BitBlt64 destination pixels after GdiFlush; explicit restore/delete cleanup',
        journal='V57PREG.BIN',journal_bytes=8192,phases=[32,33,34,35],cycles=3,
        no_physical_screen_or_performance_claim=True,no_system_binary_patch=True))
    old=read(OUT/'paint-startup-execution-plan-r2.json')
    p=dict(lab=str(OUT/'paint-regression-lab-r1'),journal='V57PREG.BIN',aggregate_targets=old['aggregate_targets'],phase_targets=old['phase_targets'],
        latest_start_UTC=old['latest_start_UTC'],protocol='paint-regression-predeclared.json',protocol_sha256=sha(OUT/'paint-regression-predeclared.json'))
    emit('paint-regression-execution-plan.json',p)
    s=(ROOT/'run_paint_startup_v57.py').read_text()
    for a,b in [('paint-startup-execution-plan.json','paint-regression-execution-plan.json'),('paint-priority-r2-resource-wait.json','paint-startup-resource-wait.json'),
        ('paint-startup386-r1','paint-regression386-r1'),('paint-startup-resource-wait.json','paint-regression-resource-wait.json'),
        ('paint-startup-run.txt','paint-regression-run.txt'),('paint-startup-delta.txt','paint-regression-delta.txt'),
        ('paint-startup-analysis.txt','paint-regression-analysis.txt'),('analyze_paint_startup_v57.py','analyze_paint_regression_v57.py'),
        ('Starting same-window startup control','Starting targeted corrected paint and private-DIB regression')]:s=s.replace(a,b)
    # Replacements above must not rewrite the dependency status to its own status.
    s=s.replace("assert read(OUT/'paint-regression-resource-wait.json')['state']=='COMPLETED'","assert read(OUT/'paint-startup-resource-wait.json')['state']=='COMPLETED'")
    put(ROOT/'run_paint_regression_v57.py',s.encode())
    print('Targeted corrected desktop and private-DIB regression predeclared and built; coordinator not started',flush=True)

if __name__=='__main__':main()
