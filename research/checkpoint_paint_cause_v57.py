from v57_common import *

def main():
    result=read(OUT/'paint-startup386-r1-analysis.json')
    assert result['same_window_class_thread_before_after_startup_cause_confirmed']
    if not (OUT/'paint/causal-checkpoint.json').exists():emit('paint/causal-checkpoint.json',dict(time_UTC=utcnow(),
        source='paint-startup386-r1-analysis.json',source_sha256=sha(OUT/'paint-startup386-r1-analysis.json'),
        cause='Parent STARTF_USESHOWWINDOW/SW_HIDE overrides first ShowWindow; original bank never explicitly shows the window again',
        first=dict(visible=False,WM_PAINT=0,BeginPaint_null=0,timers=15),
        second_same_window=dict(visible=True,WM_PAINT=64,BeginPaint_valid=64,BeginPaint_null=0,timers=16,errors=0),
        original_v56_failed_result_preserved=True,system_binary_patch_required=False,
        API_paint_and_timer_correction_validated=True,original_sequence_targeted_regression_pending=True,
        physical_screen_pixels_not_validated=True,private_DIB_regression_pending=True))
    q=read(OUT/'research-queue.json');q['updated_UTC']=utcnow()
    q['tasks'][1]['state']='STARTUP_CAUSE_CONFIRMED_SAME_WINDOW_CORRECTION_PASSES_TARGETED_REGRESSION_NEXT'
    q['active_coordinator_status']=None;q['paint_startup_result']='paint-startup386-r1-analysis.json'
    q['independent_pending_work']='Full-function physical-alias symbolic decode running; prepare full-service PIT fixture after paint regression'
    mutable('research-queue.json',q)
    text='Causa de pintura confirmada: STARTF_USESHOWWINDOW/SW_HIDE del padre mantiene oculta la primera ventana tras el primer ShowWindow. Misma ventana/clase/hilo: antes0WM_PAINT/0BeginPaint nulos/15timers; segundoShowWindow visible,64WM_PAINT/64BeginPaint válidos/16timers,0errores. Sin cambio de kernel/controlador. Fallo global v56 intacto. Próximo: regresión de secuencia original corregida y DIB privada. Último delta WORK paint-startup386-r1,868473B,CRC/reconstrucción SHA completos.'
    append_bytes(ROOT/'CURRENT-STATE.md','## v57 pintura causa confirmada 20261210T1806Z',text)
    append_bytes(OUT/'NEXT-ACTIONS.md','## Causa confirmada 1806UTC',text+'\n\nPFN:576casos nuevos de alias físicos pasan; demostración de función completa en curso, sin admisión. Continuar positivos/FLAGS/MDL y nuevo PIT de función completa. Cierre00:57:50UTC; fin01:17:50UTC.')
    print('Paint root-cause checkpoint and queue updated; no system binary change',flush=True)

if __name__=='__main__':main()
