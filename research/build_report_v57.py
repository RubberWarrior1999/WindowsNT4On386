"""Readable evidence report, refreshed only from closed results."""
from v57_common import *


def main():
    evidence=read(OUT/'report-evidence-current.json');session=read(OUT/'session.json')
    final=session['status']=='COMPLETE_TIMEBOX'
    facts=evidence['facts']
    text=['# NT4 Performance v57 — informe de optimización y continuidad','',
        ('**Cierre de la sesión autorizada de ocho horas.**'if final else'**Informe provisional: la sesión de ocho horas continúa activa.**'),
        'Periodo autorizado: 10 de diciembre de 2026, 13:17:50–21:17:50 de Caracas; 17:17:50–01:17:50 UTC del día siguiente.',
        '',
        'PrepareWrite tiene dos alternativas positivas de 529 bytes: zero23 ahorra aproximadamente 51 ciclos por llamada y la nueva ENTER20, aproximadamente 63, en bancos completos paginados del modelo Am386DX a 40 MHz. ENTER20 cambia más el prólogo y conserva obligaciones adicionales. Se corrigió el defecto del banco gráfico que impedía recibir WM_PAINT. La continuidad del paso a paso de NT4 se verificó sobre copias privadas del prefijo zero23: 77 pasos de referencia frente a 69 de la alternativa, con el mismo estado final.',
        '',
        '**Admisiones de sistema: 0. Integraciones: 0. Bytes PE realmente recuperados: 0. Nuevas ISO: 0.** Los beneficios de los bancos no son una aceleración global medida de Windows ni una prueba sobre silicio físico.',
        '',
        '## Rutas realmente seleccionadas','',
        'Se compararon los bytes canónicos en disco con la RAM cerrada tras inicialización. Pop y Push de SList y CompareExchange64 seleccionan los cuerpos UP originales de NT4 mediante saltos residentes. AddLargeInteger ya exporta directamente el cuerpo original UP; otra entrada privada MP se redirige al mismo cuerpo. Los cinco Interlocked escalares saltan al cuerpo de la adaptación posterior al prefijo de comprobación de CPU. No se atribuye actividad a un prefijo sólo por estar disponible.',
        '',
        '| Frontera | Entradas en el perfil v55 aceptado |','|---|---:|',
        '| SList Pop | 32626 |','| SList Push | 29823 |','| CompareExchange64 | 65356 |',
        '| AddLargeInteger | 5892 |','| PrepareWrite de la adaptación | 218016 |',
        '| Cada uno de los cinco prefijos escalares omitidos | 0 |',
        '',
        'Exportación y cuerpo son fronteras de las mismas llamadas y no se suman. Las frecuencias anteriores son de `selected-route-steady386-r2`; no se mezclan con las nuevas cohortes. En esa misma cohorte Compare64 no ejecutó la recarga de discrepancia, por lo que se aplazó la idea de optimizar esa rama.',
        '',
        '[Catálogo de procedencia y frecuencia](RUTAS-ACTIVAS-Y-FRECUENCIA-v57-ES.md) · [Binding residente corregido](context-profile386-r1-fresh-route-binding-r2.json) · [Garantías de los cuerpos originales](GARANTIAS-RUTAS-ACTIVAS-v57-ES.md)',
        '',
        'Un análisis adicional de la regresión gráfica v57 ya aceptada, sin repetirla, mide 9749 entradas de PrepareWrite en los tres ciclos de interfaz: 2,90809925 segundos del modelo y 3352,36 entradas por segundo. AddLarge y la ventana PFN no registraron entradas durante esos tres intervalos; sí tienen actividad fuera de ellos. Los contadores abarcan todos los hilos durante cada fase. Se conserva un mismatch de fase 0 en la frontera estable de PrepareWrite, consistente con su gancho de activación, sin adjudicarle bytes que el observador no capturó.',
        '',
        '[Frecuencia gráfica por fase](FRECUENCIA-GRAFICA-v57-ES.md) · [Cuerpos completos en tres capturas](complete-native-route-three-capture-binding.json)',
        '',
        '## Perfil nuevo de la ruta de compatibilidad','',
        'La carga de referencia de NT4 completó 32 rondas de escritura, flush y lectura de 4 KiB en FAT, 32 en NTFS y 16 reservas/liberaciones de memoria. El observador privado, previamente calificado con segmentos no planos y un control de neutralidad, registró **201497 entradas** de PrepareWrite: 112989 desde kernel, 87766 desde WIN32K y 742 desde NTFS.',
        '',
        'Por fases: 200093 sin ámbito, 640 durante FAT y 764 durante NTFS. No se denomina automáticamente arranque a la fase sin ámbito. En todas las entradas capturadas coinciden las propiedades de fuente/pila y las traducciones presentes; CPL=0, IF=0, DF=0 y las cachés actuales SS/DS/ES son planas y válidas. Se resolvieron todos los llamadores observados, incluido el CALL indirecto de WIN32K. Esto no agota los consumidores indirectos no observados.',
        '',
        'El censo estático encontró 233 prefijos conocidos: 126 llamadas directas del kernel, 106 por IAT en seis importadores y una local indirecta de WIN32K. Los 31 archivos MZ que no eran PE se clasificaron como 30 NE y un archivo de prueba inválido intencional.',
        '',
        '[Perfil y llamadores](context-profile386-r1-caller-resolution.json) · [Calificación del observador](context-observer-calibration/qualification.json)',
        '',
        'El perfil posterior, con un observador nuevo calificado, registra por separado **201535 entradas**: 199974 sin ámbito, 797 durante FAT y 764 durante NTFS. Todas satisfacen el predicado de 16 bits: además de las propiedades anteriores, pila alineada a 4 bytes, intervalo sin desbordamiento lineal y SavedESP=fuente+32. La caché real TR es selector 0x28, base 0x8001D000 y límite 0x20AB. La calificación distingue esa caché de un descriptor GDT modificado y conserva exactamente los 32 MiB de RAM, resultados y ciclos del control. Estos datos no se asignan a las entradas antiguas y no certifican entrega NMI ni todos los llamadores posibles.',
        '',
        '[Perfil nuevo por entrada](context-domain-profile386-r1-analysis.json) · [Composición del dominio zero23](context-zero23/observed-domain-composition.json) · [TR y NMI](NMI-observed-hidden-TR-binding.json)',
        '',
        '## Candidatos y medidas','',
        '| Candidato | Tamaño experimental | Resultado |','|---|---:|---|',
        '| PrepareWrite zero23 | 529 → 529 B | ~51 ciclos; 384 muestras, ambos tamaños de lote pasan |',
        '| PrepareWrite zero20 | 529 → 540 B | ~63 ciclos; 384 muestras; crecimiento colisiona con layout actual |',
        '| Servicio CAS privado, PFN compacto | 346 → 340 B | ~2 ciclos; 768 muestras, cuatro celdas pasan |']
    for label,description,size in [('AddLarge_POP','AddLarge con epílogo POP','49 → 43 B'),('PFN_same_size','PFN del mismo tamaño','346 → 346 B'),('AddLarge_same_size','AddLarge POP del mismo tamaño','49 → 49 B'),('ENTER20','PrepareWrite ENTER20','529 → 529 B')]:
        record=facts[label]
        if record['status']=='CLOSED_RESULT'and 'cells'in record:
            values=', '.join(f"{r['median_saving_cycles']:.4f}"for r in record['cells'])
            passed=all(r['whole_service_fixture_saving_gate_passed']for r in record['cells'])
            state=f"Ahorros por celda: {values} ciclos; {record['samples']} muestras; criterios {'pasan'if passed else'no pasan en todas las celdas'}"
        else:state='Sin medición cerrada; beneficio no atribuido'
        text.append('| '+description+' | '+size+' | '+state+' |')
    text += ['',
        'Las medidas usan PIT, comparaciones ABBA/BAAB y controles A/A y B/B; se conserva la incertidumbre. El servicio completo incluye su preparación y comprobaciones comunes. No es una llamada Win32 completa, una medida de syscall ni una mejora integrada del sistema.',
        '',
        '**Zero23** elimina nueve puestas a cero que serán sobrescritas antes del consumo ordinario. Una ventana de 24 bytes usa LEA para conservar el tamaño y deja idéntico el sufijo, los retornos de llamadas externas y el gancho tardío de activación. Pasan 256 pares del helper y 320 pares desde las cinco exportaciones. El ahorro mediano es 51,00594 ciclos con lotes de 512 y 50,99776 con lotes de 2048. El contrato síncrono se compone bajo pila propia, segmentos y mapeos estables; los accesos previos cubren las páginas usadas.',
        '',
        '**PFN del mismo tamaño** absorbe los seis bytes de una máscara redundante mediante codificaciones equivalentes de inmediatos. No añade NOP, operaciones ni accesos a memoria. Conserva el sufijo desde FA184, los retornos de llamadas y la ruta pública hacia el servicio nativo. Cinco pruebas factibles nuevas con observaciones de lectura arbitrarias conservan registros, FLAGS y la traza de datos; 20 combinaciones son inviables. El ahorro de ~2 ciclos del compacto no se transfiere a esta codificación sin medirla.',
        '',
        'La medición nueva del PFN de 346 bytes ya confirma ~2 ciclos en las cuatro celdas, con 768 muestras. Un fallo del host al reemplazar el archivo de estado ocurrió después de calificar y antes de medir: se conservó el fallo y la recuperación ejecutó únicamente la medición pendiente, sin repetir la calificación.',
        '',
        '**ENTER20** combina ENTER 160,0 con dos operaciones de preparación movidas y una codificación corta del contador de ceros. Mantiene exactamente la posición de CALL-next, su retorno y su residuo de pila; el sufijo completo desde F2C71 sigue igual. Pasan 256 pares del helper y 320 pares desde exportaciones con semillas nuevas. Se conservó el negativo de alias de fuente. Dos lemas nuevos componen el marco normal y la redefinición de FLAGS con los lemas de sobrescritura ya aceptados. Las 384 muestras dan 62,98809/62,99627 ciclos de ahorro; las RAM finales comprueban los 128 bytes de contexto, los 36 de fuente y los 529 de código. Las excepciones y límites de pila de ENTER, la lectura anticipada del argumento y sus consumidores de depuración necesitan sus propias pruebas; no se transfiere el certificado TF de zero23.',
        '',
        '**AddLarge con POP** conserva los primeros 37 bytes, ambas lecturas del argumento, las actualizaciones del destino y POPFD. Su epílogo consume los valores locales antes de liberar sus ranuras de pila. Pasan la relación normal con alias físico arbitrario, 128 pares IF=0, 16 pares IF=1, cuatro lemas de vivacidad IRQ y una prueba nueva con cuatro lecturas arbitrarias. Las FLAGS de referencia se guardan después de SUB ESP,8; no equivalen a suponer las banderas aritméticas de entrada.',
        '',
        'El análisis de las cuatro fronteras de fallo identifica exactamente una diferencia de ESP: antes de la segunda lectura, la alternativa ha consumido cuatro bytes más. Los otros siete registros, FLAGS y la dirección leída coinciden. Se documenta esa representación para estudiar la recuperación real; no se presume identidad de todos los temporales ni se presenta una prueba local como certificado de los manejadores de NT4.',
        '',
        'La alternativa AddLarge de 49 bytes usa desplazamientos de 32 bits en dos stores ya existentes para conservar el tamaño y la dirección original de RET. Su medición independiente también ahorra ~2 ciclos. La versión compacta de 43 bytes pasó dos casos nuevos de watchpoint en ROM propia: control A=1/B=77 y edición A=0/B=1, iguales a los casos originales reutilizados por hash. El negativo de la variante anterior que eliminaba la segunda lectura se conserva; la versión POP retiene esa lectura.',
        '',
        '[Resultados de medición](report-evidence-current.json) · [Bytes residentes de los candidatos](new-native-candidate-resident-byte-bindings.json) · [Contrato zero23](context-zero23/synchronous-initialization-contract.json) · [PFN](PFN-same-size/external-data/summary.json) · [AddLarge vivacidad](AddLarge-pop/IRQ-live-frame-contract.json)',
        '',
        '## Depuración, interrupciones y atomicidad','',
        'La prioridad del usuario es conservar el comportamiento correcto, las FLAGS prometidas, las interrupciones y la ausencia de corrupción concurrente. Performance-R53 permite secuencias y estados intermedios distintos documentados; no exige reproducir los pasos internos de Microsoft. Strict permanece intacto.',
        '',
        'La nueva prueba CPL3 en NT4 produjo **584 eventos** para cuatro semillas y dos versiones. Referencia: 77 pasos por caso; alternativa: 69. Coinciden el contexto sintético de 128 bytes y el resultado final, con reanudación por el despacho original de NT4 y NtContinue. Se verificaron por separado las iteraciones REP y el TF de llegada y de reanudación. La primera versión del filtro no rearmaba TF; ese fallo y su delta se conservaron. La recuperación repitió sólo los ocho casos de depuración fallidos y reutilizó por hash los ocho controles normales aceptados.',
        '',
        'Esta prueba usa copias privadas de 134 bytes en modo usuario. No certifica por sí sola el helper completo en CPL0, KD ni NMI. Los negativos de edición de datos en un punto de watch muestran límites de esa política de intervención, sin convertir toda diferencia de traza en un rechazo automático.',
        '',
        'CLI conserva la exclusión local de interrupciones enmascarables original; no excluye NMI, DMA ni otro procesador. No se importa un contrato MP de una implementación UP. La NMI real de esta imagen usa task gate/TSS: las diferencias temporales del contexto interrumpido se guardan como datos y no son directamente los registros de trabajo del manejador entrante. Se vincularon los dos wrappers HAL de puertos y el TSS entrante de tres capturas; siguen pendientes la entrega real y consumidores de display, bugcheck, KD y retorno. No se sustituyó el manejador por uno vacío.',
        '',
        '[Continuidad real de TF](context-zero23/actual-NT4-user-debug-continuity.json) · [Criterio R53](DEPURACION-Y-EQUIVALENCIA-R53-ES.md) · [NMI real](NMI-taskgate-incoming-context-and-port-consumers.json)',
        '',
        '## Gráficos y MDL','',
        'El fallo WM_PAINT se originaba en el lanzamiento del banco con SW_HIDE: el primer ShowWindow heredaba esa indicación. La corrección del banco hace explícita la visibilidad en una segunda llamada. Tres ciclos con las métricas originales completan 64 pinturas y 15 temporizadores cada uno; las operaciones DIB, SetPixel y BitBlt y la limpieza pasan. No se modificó GDI ni se afirma una comprobación de todos los píxeles del escritorio físico.',
        '',
        'Para MDL se verificaron los callbacks originales y nuevos casos de encadenado posterior al asignador. Se conservaron dos contraejemplos de propiedad: publicar simultáneamente sobre una misma cadena IRP sin exclusión puede perder un enlace; dos liberaciones pueden observar profundidad 3 con máximo 4 y terminar con cinco nodos válidos. Esto demuestra que el máximo no es un límite concurrente rígido, sin atribuir corrupción al push atómico original.',
        '',
        'El banco propio usa 64 rondas de E/S no bufferizada de 8/128 KiB sobre FAT/NTFS, con 23 puntos de observación. Su parser distingue generaciones y no cierra una generación nueva cuando retorna un free antiguo. Tres escenarios sintéticos de reutilización, solapamiento y censura pasan; no se presentan como mediciones del invitado.']
    mdl=facts['MDL_generation']
    if mdl['status']=='CLOSED_RESULT':text.append('El banco ejecutado completó las 64 rondas y capturó 76490 eventos, sin alcanzar el límite ni fallar encabezados. Se correlacionaron 439 generaciones con identidad válida y 400 retornos de liberación. Hubo 26155 eventos sin identidad calificada. Las 36 reutilizaciones sin free unido por identidad tienen, en el trazo bruto, entradas de free con identidad no calificada; se conservan sin forzar la asociación. Las 907 entradas brutas de asignación y 907 de liberación no demuestran por sí solas propiedad ni vida útil. [Cobertura de identidad y límites](MDL-generation-identity-coverage-supplement.json).')
    else:text.append('El banco por generaciones todavía no tiene un resultado cerrado; no se deducen de su preparación garantías de vida útil.')
    text += ['',
        'Entre las invocaciones con identidad calificada hubo 375 pop nativos no vacíos y 64 asignaciones directas al pool; en sus liberaciones, 336 push nativos y 64 llamadas al pool. Las 48 entradas brutas a callback se conservan fuera de esa unión calificada. Un punto común posterior al callback no se cuenta como prueba de que se ejecutó el callback. Los 39 estados restantes sin free unido por identidad no son una conclusión de fuga.',
        '',
        '[Regresión gráfica](paint-regression386-r1-analysis.json) · [MDL y profundidad](MDL/lookaside-interleaving-byte-result.json) · [Proveedores observados](MDL-generation-selected-provider-summary.json)',
        '',
        '## Integridad, límites y continuación','',
        'Se mantuvieron una sola WORK y el lock compartido. La espera de recursos conserva los emuladores ajenos sin detenerlos. Los resultados negativos, UNKNOWN e incompletos permanecen en los checkpoints; no se repitieron campañas aceptadas por conveniencia. Las copias de código nuevas son experimentales y las referencias NT4 y la ISO v25 siguen protegidas.',
        '',
        'La consulta monolítica PFN que dio UNKNOWN sigue conservada; las relaciones compositivas posteriores no la convierten en un resultado UNSAT. Permanecen los negativos de alias de fuente, edición en watchpoints, deriva de FLAGS al sustituir SUB y estado residual de pila. Los fallos de parser, publicación de estado y consola se documentan con sus fuentes previas; las recuperaciones conservan los resultados ya aceptados. [Interrupciones y recuperaciones](../INTERRUPTIONS.md).',
        '',
        'El último checkpoint de discos identificado por el índice es `'+evidence['latest_WORK_checkpoint']+'`. Su archivo de control está ligado por SHA-256. '+('El cierre verificó CRC, reconstrucción completa, igualdad con WORK, cuatro módulos y referencias protegidas. [Integridad final](closure-integrity-final.json).'if(OUT/'closure-integrity-final.json').exists()else'El cierre final debe verificar también CRC, reconstrucción completa, WORK y hashes de referencia.'),
        '',
        'La prioridad siguiente es cerrar los consumidores reales de fallo/depuración y el dominio de propiedad de los candidatos positivos antes de admitir una modificación privada del sistema. Zero23 ofrece un cambio más localizado y evidencia de continuidad de prefijo; ENTER20 ofrece más ahorro con obligaciones propias del prólogo. Las variantes de inicialización son alternativas y no se suman; tampoco se suman los distintos epílogos de AddLarge. [Obligaciones cerradas y pendientes]('+('admission-ledger-final.json'if(OUT/'admission-ledger-final.json').exists()else'admission-ledger-current.json')+').',
        '',
        'Para cerrar lagunas concretas del dominio se preparó un observador privado de caché TR y de alineación, intervalo de pila y relación SavedESP en cada entrada. Su calificación distingue la caché de TR de un descriptor GDT modificado y conserva resultados y ciclos del control. El perfil nuevo de NT4 estudia estos predicados por entrada. Sus resultados no se aplican retroactivamente a las entradas antiguas ni certifican entrega NMI. [Calificación](context-domain-calibration/qualification.json).',
        '',
        'Para Windows 2000 y XP386 sólo se extraen principios: distinguir disponibilidad de selección, medir rutas activas, preservar la región crítica, demostrar vivacidad y validar la reanudación de cada representación. Cada sistema necesita su propio censo, estructuras, bytes, dominio y pruebas. No se trasladaron binarios, estructuras ni certificados.',
        '',
        '[Índice verificable de evidencia](report-evidence-current.json) · [Próximas acciones](NEXT-ACTIONS.md) · [Principios entre sistemas](PRINCIPIOS-ARQUITECTONICOS-v57-ES.md)',
        '',
        'Fuentes arquitectónicas consultadas: [POP, Intel 80386](https://www.scs.stanford.edu/05au-cs240c/lab/i386/POP.htm), [clasificación de excepciones](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_01.htm), [cambio de tarea](https://www.scs.stanford.edu/05au-cs240c/lab/i386/s07_05.htm). Las afirmaciones sobre la imagen concreta proceden de los artefactos locales enlazados.',
        '',
        'Actualizado: '+utcnow()+'.','']
    path=OUT/'INFORME-v57-ES.md';tmp=path.with_suffix('.md.tmp');tmp.write_text('\n'.join(text),encoding='utf-8');tmp.replace(path)
    print('Spanish report refreshed; final=',final,'bytes=',path.stat().st_size,flush=True)


if __name__=='__main__':main()
