# Contratos de CMPXCHG en WIN32K

Sesión del 12 de diciembre de 2026. Validación local sobre las imágenes del proyecto. No se escribió en el PE, la instalación, la VM o las referencias. Strict y Performance-R53 se conservan.

## Selección y procedencia

Se verificaron en el WIN32K canónico y en la RAM de la cohorte v57 los cinco desvíos, cada trampolín completo, los primeros consumidores de FLAGS, la tabla de seis prefijos LOCK y el enlace IAT A0127C14 al helper 801F2C40. Los cuerpos software pertenecen a la adaptación existente. Se contrastó el opcode conservado en la rama nativa con el manifiesto histórico de los sitios. No se atribuyeron al 386 ejecuciones de esa rama.

| RVA de la instrucción histórica | Prefijo seleccionado | Tras PrepareWrite | Entradas | Operación | Primer consumidor |
|---|---|---|---:|---|---|
| C3494 | 12807A | 1280A6 | 25.025 | [ECX], EDX | JNE trasladado |
| C34F2 | 1280FB | 128127 | 21.439 | [ECX+4], EBX | MOV EBX,EAX y JNE |
| C35DB | 12817B | 1281A7 | 13.736 | [ECX+4], EBX | MOV EBX,EAX y JNE |
| C369F | 1281FB | 128227 | 5.307 | [ECX+4], EBX | MOV EBX,EAX y JNE |
| C3470 | 127FFA | 128026 | 5.217 | [ECX], EDX | JNE trasladado |

Suman 70.724 entradas a PrepareWrite entre 201.535. No equivalen a operaciones terminadas. En los tres casos con desplazamiento +4 el desvío comienza un byte antes. La cadena real incluye NOP y otro JMP. El primer intento de validación supuso erróneamente un salto directo en los cinco casos y falló. La corrección comprueba ambas formas y conserva los NOP de la tabla LOCK. El estudio de eliminación del salto adicional corresponde a la línea de compactación.

## Cambios probados fuera del PE

- **ECX12**. El epílogo original seleccionaba los bits con dos AND y un OR. Se aplica F XOR ((F XOR N) AND 0x8D5) conservando los demás bits de F. Se reduce la fusión de 16 a 12 bytes. POPAD, POPFD y el salto corto se adelantan cuatro bytes. Se omite una escritura intermedia en la palabra privada de FLAGS.
- **EAX11**. Se cambia POP ECX por POP EAX tras PUSHFD. EDX conserva la segunda lectura en el camino desigual y la copia al EAX guardado. La forma de acumulador AND EAX,0x8D5 ocupa cinco bytes. La fusión ocupa 11 bytes. El nuevo hueco incluye un NOP sin ejecutar para mantener fronteras. El destino compartido, las CALL, la ruta nativa y ambas lecturas de la rama desigual permanecen.
- El mayor potencial son cinco huecos de cinco bytes, 25 en total. Solo cinco son adicionales respecto a los veinte de ECX12 ya contemplados en la estimación anterior. No hay espacio PE reutilizado ni certificado, trampolines eliminados o ciclos medidos. No se extrapola la medición anterior del XADD. El nuevo tamaño no demuestra aceleración.

## Alcance del contrato

| Aspecto | Evidencia y límite |
|---|---|
| Resultado | En dominio estable y disjunto, EAX recibe el valor anterior. Al coincidir se almacena la fuente. Si difiere se conserva la segunda lectura y no se escribe el objetivo en este respaldo. No se extrapola la traza al bus de una instrucción nativa en otro procesador. |
| Registros y FLAGS | En la frontera posterior a POPFD se prueban ocho GPR, ESP incluido, los seis bits de la resta EAX menos memoria, y el resto de la imagen válida bajo máscara 0xED7 con bit 1 fijado. Además se comprueba el MOV del llamador donde existe y el destino del JNE. No se incluyen TF, RF ni configuraciones de privilegio arbitrarias. |
| Memoria | Secuencia de 32 bits lectura y escritura al coincidir, dos lecturas al diferir. Mismos PC y anchos de esos accesos. Una escritura privada intermedia menos. Se requiere pila propia, RAM ordinaria, mapeos estables, segmentos planos y ausencia de alias físicos del destino con pila, código o IAT. No se acredita MMIO. |
| Interrupciones | Análisis conservador de 136 pares PC e IF del helper residente. Ambas ramas de cada Jcc y ambos IF al retornar MM se consideran posibles. RET 0x10 normal solo se alcanza con IF0. Hay STI en F2DDF y F2E33 antes de la operación. La lectura de sondeo con IF1 no es la lectura de compromiso. POPFD restaura IF después de la operación. |
| Atomicidad UP | Condicionada a exclusión de escritor ajeno durante las dos operaciones de memoria. Se contrastaron 278 interposiciones con IF1, 176 antes y 102 después. Todas son serializables en el modelo de un escritor. Se utilizó el helper de 529 bytes con retorno normal MM simulado cuando procedía. |
| MP, DMA y NMI | IF local no excluye otro agente. En ambas versiones 180 escrituras forzadas durante la ventana IF0 dan un resultado no serializable. Por ejemplo, con memoria y comparando 3, actualización 9 y escritura ajena 7 entre lectura y escritura, el éxito con memoria final 9 no admite ninguno de los dos órdenes seriales. Son controles fuera del dominio, no observaciones reales de NMI ni de corrupción de NT4. Sin admisión MP. |
| Excepciones | El modelo reanuda fallos inyectados en su mismo PC. En EAX11, EAX y ECX pueden diferir durante el fallo. No se certifica que los manejadores nativos interpreten esos temporales correctamente. Se conserva la obligación de recuperación real, depuración funcional, consumidores, sincronización y referencias externas. |

## Resultados reproducibles

- **ECX12**. Diez consultas de violación Z3 insatisfacibles, una por sitio y resultado, con IF0 e IF1 satisfacibles y controles negativos de ZF. En Unicorn hubo 1.020 pares con ABI de retorno del helper modelada. Se distribuyen en 640 normales, 320 cruces de página, 30 fallos reanudados, 20 interposiciones previas o posteriores y diez interferencias fuera del dominio.
- **Helper residente y ECX12**. Otros 440 pares con las instrucciones reales y palabras PDE/PTE sintéticas. 80 terminan y 360 coinciden hasta la frontera de servicios o sondeo. De estos últimos, 260 llegan antes de ExRaiseStatus, 60 antes de MM y 40 antes del sondeo de byte. Se contrastaron 128 bytes del contexto vivo, el estado de registros, la pila y la secuencia de validación. No se simularon como éxitos las 360 observaciones parciales.
- **Interposición y ECX12**. Otros 498 pares, desglosados en 40 controles, 278 escrituras IF1 y 180 negativos IF0. El estímulo solo modela la escritura, sin entregar una IRQ real.
- **EAX11**. Diez consultas adicionales de violación insatisfacibles y 358 pares. Son 40 controles, 278 interposiciones IF1, 20 fallos de escritura y 20 fallos de segunda lectura reanudados. El primer intento de la prueba de reinicio contó el fallo planificado como inesperado y se detuvo en la aserción de schedule.py. La versión corregida registra ambas clases de fallo por separado y exige exactamente el previsto. Se comparó de nuevo el original como control de la variante distinta.
- En total, 20 comprobaciones de violación Z3 y 2.316 comparaciones por pares, incluidos resultados parciales y negativos que no demuestran equivalencia universal. No son ejecuciones en silicio, ni pruebas de arranque o del despachador NT4.

## Reproducción y pendientes

Desde esta carpeta y con el entorno Python del proyecto, ejecutar en orden. Las salidas se verifican si ya existen.

```powershell
python -B bindings.py
python -B prove.py
python -B regress.py
python -B helper_matrix.py
python -B schedule.py
python -B accumulator.py
```

Los datos están en bindings.json, proofs.json, regression.json, helper-matrix.json, schedule.json y accumulator.json. En el último se detallan los bytes de EAX11 y los cambios de registro al fallar. CHECKPOINT.md conserva el control previo. SHA256SUMS.txt cubre todos estos archivos.

Priorizar la continuidad real de EAX11 ante fallos de la segunda lectura y de escritura en NT4. Comprobar referencias entrantes y propiedad de los huecos antes de cualquier reutilización, incluyendo la tabla LOCK. Medir ambas variantes en PIT si se califica el banco específico. No integrar mientras permanezcan abiertas las garantías necesarias.
