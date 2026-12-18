# MDL: capacidad compuesta y obligaciones de propiedad de NT4

La fuente es `performance-v55/MDL/active-allocation-lifetime-contracts.json`:
IoAllocateMdl, IoFreeMdl, MmCreateMdl y MmProbeAndLockPages tienen cuerpos originales
de NT4 iguales a disco y RAM en la cohorte registrada. Se reutiliza esa evidencia;
no se vuelve a ejecutar la campaña ni se trasladan estructuras de otros sistemas.

## Capacidad solicitada frente a capacidad realmente poseída

La prueba nueva `positive-capacity-composition.json` compone dos cálculos distintos
del código original. Para Length positivo, bit31 cero, offset0..4095 y hasta16376
páginas, el tamaño completo que termina almacenándose como WORD en el descriptor
coincide con28+4×páginas. La solicitud es120bytes hasta23páginas o28+4×páginas
después; cubre el tamaño y todos los PFN y no trunca el WORD. La prueba conserva
aritmética32bits y ramas unsigned. No repite las consultas aceptadas del padre.

Esto no demuestra que una dirección devuelta por un allocator tenga esa capacidad,
residencia o propiedad. En la rama pequeña, el callback indirecto tras un lookaside
vacío debe cumplir su contrato propio. Los retornosNULL y ambos tipos de pool
siguen siendo caminos reales. El contraejemplo nuevo muestra por qué extender
120bytes a más de23páginas perdería capacidad; no se propone esa modificación.

Length0 queda fuera de la composición nueva. Se conserva íntegro el resultado
anterior de MmSizeOfMdl: DWORD40001Ch/400020h y relación de los16bits bajos. No se
sustituye por una fórmula intuitiva de cero páginas ni se infiere capacidad real
de ese valor completo. Tampoco se borra todo el encabezado de MmCreateMdl:
el camino preasignado deja ocho bytes sin inicializar según su contrato registrado.

## Transferencias concretas que requieren composición adicional

| Frontera original (RVA) | Comportamiento observado en los bytes | Obligación pendiente |
|---|---|---|
| IoAllocateMdl1170B →3E320 | Pop del lookaside pequeño; tras inicializar,3E320 selecciona el cuerpo UP3E368 | El nodo retornado debe pertenecer a la generación actual, estar vivo y tener capacidad120; CLI del Pop no prueba esto |
| 1172C | Callback indirecto si el lookaside quedó vacío | Contrato del callback, capacidad y fallo; no asumir el allocator moderno de otro Windows |
| 11740 y11768 | Solicitudes de pool; segundo camino condicionado al estado del hilo y marca4000h | Propiedad del almacenamiento realmente devuelto y liberador compatible |
| 11777..117BB | Inicializa campos del descriptor adquirido | Bytes no escritos, capacidad, PFN y permisos no se certifican por un retorno noNULL |
| 117BF..117DF | Publica en IRP+4 o recorre el encadenamiento y enlaza al final | IRP vivo; cadena válida, finita y suficientemente serializada; el tramo no añade por sí mismo un lock |
| IoFreeMdl12251 | Unmap condicional según bit20h | Validez del mapping y relación con el descriptor; no equivale a desbloquear PFN |
| 1227F /12293→3E344 | Callback de devolución o Push del lookaside, condicionado por flags/profundidad | Ausencia de lectores pendientes y generación correcta; tras inicializar3E344 selecciona UP3E37C |
| 1229B | Devolución a ExFreePool | Procedencia compatible; un objeto de pila del llamador no puede convertirse automáticamente en propiedad del pool |
| Probe1F71B..1F726 | Existe camino parcial con llamada a Unlock y posterior RaiseStatus | Todas las fronteras SEH, progreso parcial y referencias restantes aún no están compuestas |

IoFreeMdl no llama directamente a MmUnlockPages en el cuerpo auditado y libera un
descriptor; no se transforma esto en una prueba de desbloqueo de páginas ni de
liberación de toda una cadena. Un balance global679alloc/679free,416probe/416unlock
y2058map/2058unmap tampoco empareja objetos ni generaciones.

## Relación con Interlocked y PrepareWrite

Las dos llamadas de lookaside enlazan una ruta MDL original con los SList originales
realmente seleccionados. La exclusión UP por IF de esas operaciones conserva su
alcance original: no cubre por sí sola MP, NMI, DMA, reutilización o lectores ajenos.
No existe autorización para quitar validaciones, locks o recuperación de memoria.

El bloque128bytes de PrepareWrite es un contexto temporal distinto. Sus relaciones
normales por regiones, incluida la nueva variante LEA, no acreditan propiedad de
una MDL ni éxito de COW. Las llamadas MM excluidas del dominio rápido siguen abiertas.
El alcance lineal/físico está declarado en `../MEMORY-MODEL-SCOPE-ES.md`.

No se creó una stack-MDL, se modificó una estructura ni se admitió una optimización.
Windows2000 y XP386 pueden reutilizar esta separación entre solicitud, capacidad,
propiedad, publicación y reclamación; deben reconstruir sus propios contratos.
