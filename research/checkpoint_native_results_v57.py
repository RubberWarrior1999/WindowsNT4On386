from v57_common import *

def main():
    paint=read(OUT/'paint-regression386-r1-analysis.json');assert paint['targeted_functional_regression_pass']
    pit=read(OUT/'full-service-PIT/measurement/r1-analysis.json');assert all(c['whole_service_fixture_saving_gate_passed']for c in pit['cells'])
    db=read(OUT/'AddLarge-DB/r1-analysis.json');assert db['native_model_debug_argument_edit_difference_confirmed']
    text='Pintura: regresión original corregida con segundoShowWindow pasa3ciclos×64pinturas/15timers; DIBFill64/SetPixelABCDEF/BitBlt64 ycleanup pasan. Defecto de banco resuelto; v56fallo global intacto. NuevoPFN completo paginado:768muestras, cuatroceldasCASmatch/mismatch N512/2048, ahorro1.98065–2.00521ciclos; todosgatesAB/AA/BB/reloj pasan. Incluye caller de reset/checksum/FLAGS/stack; noWin32API ni Windowsglobal. AddLargeDB4casos386:controlesA1B77ambos; edición de argumento después del primerread da referenciaA0B1 vs candidatoA1B77, ambosretornos iguales, hardwaretrapDR6B0/PCexacto/IRETD. Consumidor de depuración sigue abierto, sin admisión. WORK último delta paint-regression386-r1,882188B,archivoSHA3e16ca31641023050867ba77b6444aca2c88434b3921bbfa92d8b1f5fbbb7876. Coordinadores terminados/sesiones recogidas,LOCKausente.'
    append_bytes(ROOT/'CURRENT-STATE.md','## v57 pintura regresión y native PIT/DB 1834UTC',text)
    append_bytes(OUT/'NEXT-ACTIONS.md','## Resultados nativos y continuación',text+'\nSiguiente hipótesis: reducir zero-stores sobre campos que PrepareWrite sobrescribe; conservar contenido final, estudiar alias de contexto/fallos/debug antes de medir. Entrada PrepareWrite=F2C40; F2E48escola restaurada tardíamente, noentrada.')
    emit('native-results-1834-summary.json',dict(time_UTC=utcnow(),paint_sha256=sha(OUT/'paint-regression386-r1-analysis.json'),
        PFN_whole_service_sha256=sha(OUT/'full-service-PIT/measurement/r1-analysis.json'),AddLarge_DB_sha256=sha(OUT/'AddLarge-DB/r1-analysis.json'),
        full_service_cells=[{k:c[k]for k in ['case','n','median_saving_cycles','bootstrap95','AA_BB_p95','whole_service_fixture_saving_gate_passed']}for c in pit['cells']],
        no_candidates_admitted=True,no_actual_executable_bytes_recovered=True,no_new_ISO=True,budget=budget()))
    q=read(OUT/'research-queue.json');q['updated_UTC']=utcnow();q['active_coordinator_status']=None;q['tasks'][1]['state']='RESOLVED_TEST_STARTUP_VISIBILITY_CORRECTION_THREE_ORIGINAL_METRIC_CYCLES_AND_DIB_PIXEL_REGRESSION_PASS'
    q['tasks'][5]['state']='NEW_FULL_SERVICE_PAGED_PIT_768_SAMPLES_ALL4CELLS_PASS_APPROX2CYCLES_NO_API_OS_CLAIM'
    q['independent_pending_work']='New PrepareWrite context-zeroing dataflow hypothesis and exception/debug contracts; no old campaign replay'
    q['full_service_PIT_result']='full-service-PIT/measurement/r1-analysis.json';q['AddLarge_DB_result']='AddLarge-DB/r1-analysis.json';mutable('research-queue.json',q)
    print('Native results and queue saved; no milestone end, no candidate admission',flush=True)

if __name__=='__main__':main()
