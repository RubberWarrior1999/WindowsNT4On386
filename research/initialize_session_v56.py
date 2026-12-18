from v56_common import *
from datetime import timedelta
assert not (OUT/'session.json').exists()
start=datetime.fromisoformat('2026-12-10T11:40:35+00:00');deadline=start+timedelta(hours=5)
request=Path(r'C:\Users\user\.codex\attachments\70ce3bee-912f-467c-b2a1-1f3bb6bbb08d\Texto pegado.txt')
emit('session.json',dict(status='ACTIVE',start_UTC=start.isoformat(),deadline_UTC=deadline.isoformat(),
    close_experiments_UTC=(deadline-timedelta(minutes=20)).isoformat(),timezone='America/Caracas',
    start_local='2026-12-10T07:40:35-04:00',deadline_local='2026-12-10T12:40:35-04:00',
    duration_seconds=18000,request_sha256=sha(request),storage_cap_bytes=15_000_000_000,
    original_v55_deadline_unchanged=True,Performance_R53_unchanged=True,Strict_unchanged=True,
    no_new_game_tests=True,single_VM_and_shared_lock=True))
tasks=[('C01','Verify v55 receipt, CAS and full delta reconstruction'),
 ('C02','Run previously unexecuted diskless native fault controls when resource free'),
 ('C03','Close existing candidate fault/debug/consumer decisions without changing contracts'),
 ('C04','FLAGS liveness: LAHF/SAHF, OF, AH, stack residual and interrupt obligations'),
 ('C05','Frequent PrepareWrite, scalar and user XADD/CMPXCHG assistance contracts'),
 ('C06','PIT measurements with predeclared controls for admissible component hypotheses'),
 ('C07','MDL/PFN ownership and exception composition'),
 ('C08','Conditional private integration and OS regressions only after admission'),
 ('C09','Final20min: close experiments, integrity, Spanish report and reproducible checkpoint')]
emit('research-queue.json',dict(updated_UTC=utcnow(),tasks=[dict(id=i,title=t,status='QUEUED')for i,t in tasks],
    continue_after_every_milestone=True,eligible_binary_optimization_set=[]))
p=ROOT/'AGENTS.md';old=p.read_text(encoding='utf-8')
put(OUT/'parent-project-AGENTS.md',old.encode())
p.write_text('''# NT4 Performance v56: sesión autorizada

Aplican las instrucciones globales y de Descargas. Nueva autorización explícita:
2026-12-10 11:40:35–16:40:35 UTC, 07:40:35–12:40:35 Caracas. Reservar desde
16:20:35 UTC para cierre. No finalizar por un hito; avanzar a la siguiente tarea
viable. Mantener performance-v56/session.json, research-queue.json, NEXT-ACTIONS.md,
CURRENT-STATE.md e INTERRUPTIONS.md. Checkpoints verificables cada15–30min y tras
experimentos importantes. Preservar negativos, UNKNOWN y pruebas inconclusas.

Prioridad: contratos de Interlocked activos y ayudas frecuentes; cerrar candidatos
existentes antes de ampliar catálogo. Línea específica FLAGS/LAHF/SAHF/OF/AH/pila.
No repetir variantes rechazadas sin hipótesis materialmente distinta, prefijos
puenteados ni el A/A de CAS completo cuyo método falló precisión. Reutilizar v55.

Performance-R53, Strict, ISOv25 y referencias intactas. No debilitar protección,
atomicidad, sincronización, excepciones, depuración, memoria ni recuperación.
Separar UP/MP y todas las capas de prueba. Integrar sólo tras admisión completa.
No trasladar binarios, offsets, estructuras o certificados entre sistemas.
DDRAW secundario; ninguna prueba nueva de juegos. Detector CPU: esfuerzo limitado.

15GB conjuntos; reserva25GB; no nuevas imágenes bajo35GB libres. Una sola VM,
lock performance-v53/active-vm.lock antes de preparación. No detener emuladores
ajenos ni duplicar coordinadores. Si están ocupados avanzar offline.
No modificar plazos de runners anteriores. Crear continuaciones versionadas;
no usar restauradorv54. Partir del delta v55 selected-route-steady386-r2 sólo
tras comprobar hashes y reconstrucción. No sobrescribir WORK divergente.
''',encoding='utf-8')
with(ROOT/'CURRENT-STATE.md').open('a',encoding='utf-8')as f:
    f.write('\n## Nueva sesión v56 autorizada\n\nInicio11:40:35UTC, plazo16:40:35UTC; cierre de experimentos16:20:35UTC. Se retoma v55 sin modificar sus ejecutores ni sus resultados. Verificación de recibos/delta pendiente antes de usar WORK. Instrucciones globales y Descargas leídas.\n')
(OUT/'NEXT-ACTIONS.md').write_text('''# Próximas acciones v56

Verificar recibo finalv55, checkpoint CAS y reconstrucción del último delta.
No preparar WORK si diverge. Ejecutar ROM de fallos pendiente con runner v56,
sólo con recurso libre y lock compartido. Mientras tanto: FLAGS/LAHF/SAHF,
contratos de rutas frecuentes y candidatos existentes. No integrar sin admisión.
Conservar plazos anteriores; plazo v56 y últimos20min en session.json.
''',encoding='utf-8')
print('v56 authorized:',start.isoformat(),'through',deadline.isoformat(),flush=True)
