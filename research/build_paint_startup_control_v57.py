from v57_common import *


def main():
    source=(ROOT/'build_guest_v56.py').read_text().replace('from v56_common import *','from v57_common import *')
    put(ROOT/'build_guest_v57.py',source.encode())
    from build_guest_v57 import build
    b=build(ROOT/'paint_startup_control_v57.c',OUT/'paint-startup-lab-r1');emit('paint-startup-build.json',b)
    emit('paint-startup-predeclared.json',dict(time_UTC=utcnow(),source_sha256=b['source_sha256'],exe_sha256=b['exe_sha256'],
        hypothesis='Parent uses STARTF_USESHOWWINDOW/SW_HIDE; a first ShowWindow may honor hidden startup state. Compare the same window before/after a second explicit ShowWindow without changing class, brush, thread, kernel or driver.',
        journal='V57PNT4.BIN',journal_bytes=8192,phases=[30,31],invalidations_per_phase=64,
        prior_r3_results_must_be_reviewed_before_execution=True,not_automatic_next_VM=True,
        captured=['GetStartupInfo flags/show mode','visibility after create/first/second show','WM_PAINT entry vs BeginPaint null/nonnull','UpdateWindow and error observations','timer messages','clip and drawing returns','window cleanup'],
        corrected_metric_requires_additional_nonnull_BeginPaint_and_timer_after_second_show=True,
        before_state_is_diagnostic_not_retrospectively_accepted=True,
        no_background_class_change_no_parent_DLL_change_no_system_patch=True,
        no_physical_pixel_or_integrated_speedup_claim=True,
        modern_documentation_guides_hypothesis_not_NT4_certificate=True,
        source_links=['https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-showwindow','https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-updatewindow']))
    print('New conditional startup-control bank built; same-window second-show hypothesis predeclared; no extra VM/coordinator launched',flush=True)


if __name__=='__main__':main()
