"""OS-neutral accounting contract. A state sample is never a time interval."""
from r11_common import *

class Timeline:
 def __init__(self,start,end,admitted_categories):
  assert start<=end;self.start=start;self.end=end;self.categories=set(admitted_categories);self.intervals=[]
 def add(self,start,end,category,evidence):
  assert category in self.categories and self.start<=start<=end<=self.end
  assert evidence.get('continuous_interval_qualified') is True,'Samples/publication events are not continuous interval evidence'
  assert evidence.get('kernel_sha256') and evidence.get('adapter_qualification_sha256')
  assert all(end<=a or start>=b for a,b,_,_ in self.intervals),'Overlapping intervals cannot be summed'
  self.intervals.append((start,end,category,evidence))
 def finish(self):
  totals={k:0 for k in self.categories}
  for a,b,kind,evidence in self.intervals:totals[kind]+=b-a
  known=sum(totals.values());total=self.end-self.start
  assert 0<=known<=total
  return dict(total_model_cycles=total,classified_model_cycles=totals,unknown_model_cycles=total-known)

def main():
 p=O/'methodology';p.mkdir(exist_ok=True)
 evidence=dict(continuous_interval_qualified=True,kernel_sha256='synthetic-fixture-only',adapter_qualification_sha256='synthetic-fixture-only')
 cpu=Timeline(0,100,['target_CPU','other_thread_CPU','IRQ','DPC','idle'])
 for a,b,c in [(0,10,'target_CPU'),(10,50,'other_thread_CPU'),(50,80,'target_CPU'),(80,85,'IRQ'),(85,100,'target_CPU')]:cpu.add(a,b,c,evidence)
 state=Timeline(0,100,['Running','Ready','Waiting'])
 for a,b,c in [(0,10,'Running'),(10,50,'Ready'),(50,100,'Running')]:state.add(a,b,c,evidence)
 a,b=cpu.finish(),state.finish();assert a['classified_model_cycles']['target_CPU']==55 and b['classified_model_cycles']['Running']==60
 assert a['unknown_model_cycles']==b['unknown_model_cycles']==0
 try:cpu.add(2,5,'target_CPU',evidence)
 except AssertionError:pass
 else:raise AssertionError('Overlap admitted')
 unknown=Timeline(0,100,['target_CPU'])
 try:unknown.add(0,100,'target_CPU',dict(continuous_interval_qualified=False))
 except AssertionError:pass
 else:raise AssertionError('Sample extrapolation admitted')
 assert unknown.finish()['unknown_model_cycles']==100
 atomic_save(p/'ledger-regression.json',dict(passed=True,synthetic_fixture_not_XP_measurement=True,
  inclusive=100,target_CPU=55,Running_state=60,Ready=40,IRQ=5,
  overlapping_intervals_rejected=True,sample_extrapolation_rejected=True,unobserved_time_kept_unknown=True,
  implementation_sha256=digest(Path(__file__))))
 adapter=dict(revision='R11-accounting-contract-v1',layers=['Exclusive instruction/IRQ/DPC/idle execution','Target Running/Ready/Waiting residence','Nested inclusive API latency'],
  forbidden=['Sum overlapping API calls as elapsed CPU time','Equate KTHREAD Running with exclusive thread CPU execution','Use CurrentThread publication as the exact context-switch boundary',
   'Identify thread ownership solely from ApcState.Process','Combine module instances across unload/reload','Interpret unknown counters as zero','Infer idleness from uptime'],
  required_identity=['exact kernel SHA-256','kernel build and CodeView GUID/ages','CPU effective table/frequency/multiplier','EPROCESS and process creation identity',
   'ETHREAD creation identity and Cid/ThreadsProcess ownership','active APC process/CR3 separately','module hash/base/size/load and unload epochs','trace SHA-256 and observer/analyzer SHA-256'],
  required_coverage=['Instruction completion and deferred TSC commit','Faults and nested IRQ accounting','Context-switch continuations and partial publication windows',
   'Actual WaitMode byte and AccessMode byte separately','All reachable state transitions or explicit unknown intervals','HLT/idle distinct from productive execution','No new guest writes from instrumentation'])
 atomic_save(p/'accounting-contract.json',adapter)
 for name in ['NT4','Windows2000','Server2003']:
  atomic_save(p/(name+'-adapter-required.json'),dict(OS=name,status='UNQUALIFIED_NO_OFFSETS_IMPORTED',kernel_sha256=None,symbol_identity=None,typed_fields={},
   compatibility_certified=False,required_before_use=['Verify local build/type layouts and symbols','Validate identity during process attachment and CR3 transitions','Run nonmodification and IRQ/PIT/CPU-frequency fixtures',
    'Validate dispatch, fault/unwind and module-residence events inside this exact OS','Compare direct and cached analysis with the same raw-trace hash']))
 (p/'METODOLOGIA-REUTILIZABLE.txt').write_text('''R11 — separación reproducible de costes y planificación

Los datos crudos, la identidad completa de cada imagen y el reloj del modelo son la referencia. El tiempo del anfitrión, el PIT del invitado y las operaciones completadas se conservan por separado.

1. Congelar entrada y arranque: disco/NVR/RTC/configuración, binarios, semilla y resolución del temporizador. Registrar el comienzo efectivo, la actividad de arranque y las trazas; un uptime común no garantiza un estado común.
2. Adaptar el núcleo: verificar símbolos, tipos, convenios de llamada y offsets de la versión exacta. Distinguir el propietario ETHREAD del espacio APC asociado temporalmente. No copiar los offsets de XP a otro NT.
3. Calificar la observación: demostrar ausencia de escrituras o cambios de ciclos/IRQ y comprobar la frecuencia efectiva. Anotar eventos no cubiertos; no sustituirlos por ceros.
4. Mantener tres capas independientes: ejecución exclusiva, estado de planificación y latencia inclusiva. Las llamadas anidadas y las operaciones MDL se particionan sin doble conteo. Running no equivale a CPU exclusiva si contiene IRQ/DPC.
5. En el intérprete 86Box, comprometer el coste después del ajuste real de TSC, con fallos/IRQ contabilizados. Una captura anterior al commit no contiene aún todos los ciclos. Las transiciones parciales PCR/CR3 y las continuaciones de interrupciones requieren cobertura explícita.
6. Medir Sleep ausente, Sleep(0) y Sleep(1) como contratos diferentes. Conservar cambios de prioridad, quantum, actividad de servicios, ESENT, fallos y disco. No modificar servicios o prioridades como una supuesta solución.
7. Repetir con resets independientes y orden alternado. Verificar identidad de procesos/archivos y trayectorias completas, no sólo medianas. Si el modelo repite exactamente las trazas, informar determinismo y evitar intervalos estadísticos ficticios.
8. Guardar índices y resultados ligados a SHA-256 de traza, analizador y adaptador. Comparar el análisis directo con el indexado antes de admitir el caché. No indexar flujos abiertos. La compresión debe ser reversible y verificarse por contenido.
9. Separar conclusiones: hallazgo, demostración, microbenchmark PIT, validación dentro del SO e integración. Mantener las rutas generales cuando exista cualquier obligación de memoria/concurrencia abierta.

El ledger de R11 v1 sólo aporta muestras y contadores observados. No suministra todavía intervalos exclusivos completos: esos campos permanecen desconocidos. Los adaptadores NT4/2000/2003 de esta carpeta son contratos pendientes, no implementaciones certificadas.

Windows 2000/Am386: estudiar las diferencias 135/8.527 rondas gráficas y 984/26.041 iteraciones concurrentes como dos problemas inicialmente independientes. No transferir automáticamente la explicación de Sleep/arranque de XP.
''',encoding='utf-8')
 print('R11 reusable accounting contracts/regressions saved; other OS adapters remain unqualified')

if __name__=='__main__':main()
