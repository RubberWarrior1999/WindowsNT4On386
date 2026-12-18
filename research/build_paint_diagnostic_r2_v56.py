from v56_common import *
from build_guest_v56 import build

def main():
    build_record=build(ROOT/'paint_diagnostic_r2_v56.c',OUT/'paint-diagnostic-lab-r2');emit('paint-diagnostic-build-r2.json',build_record)
    emit('paint-diagnostic-predeclared-r2.json',dict(source_sha256=sha(ROOT/'paint_diagnostic_r2_v56.c'),exe_sha256=build_record['exe_sha256'],
        journal='V56PNT.BIN',journal_bytes=4096,phases=[25,26],windows=2,ordinary_invalidations_per_window=16,
        first_window_matches_failed_class_setup=True,second_window_has_standard_background_and_redraw_styles=True,
        new_signals=['WM_PAINT delivery count before BeginPaint','BeginPaint HDC and immediate LastError','client and clip bounds','FillRect/TextOut/EndPaint results','GetPixel sample','UpdateWindow results and immediate LastError','explicit own SendMessageWM_PAINT','own GetDC result','timer and cleanup outcomes'],
        reason='Prior unmodified reference profilePaints0/Timer15 failed; distinguish no paint delivery, nullDC, clipping, and class setup without replaying accepted synchronization/API tests',
        LastError_values_are_observations_not_automatically_failures_on_success=True,
        private_guest_desktop_never_activated_on_host=True,own_windows_and_messages_only=True,no_games_or_DDRAW_campaign=True,
        previous_global_paint_failure_retained=True,no_new_optimization_or_integration=True,
        requires_previous_coordinator_terminal_and_latest_delta_and_payload_integrity_review=True,
        latest_OS_start_UTC='2026-12-10T16:00:35+00:00',no_new_coordinator_started=True))
    print('Paint diagnostic prepared:two private windows, new delivery/DC/clip/pixel evidence; no VM launched and previous negative retained',flush=True)

if __name__=='__main__':main()
