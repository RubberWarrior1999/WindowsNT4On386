# NT4 80386 UP · Sitios originales y salto directo en WIN32K

## Resultado

Se implementó en memoria una variante que evita **un NOP y un JMP adicional** en tres rutas CMPXCHG de WIN32K. El primer salto va al mismo prefijo seleccionado. El cuerpo atómico y su llamada de preparación permanecen en el trampolín. Hay **cero trampolines retirados, cero bytes PE certificados como libres y cero imágenes modificadas**.

Las tres rutas sumaron **40.482 de 201.535 entradas observadas** al ayudante en la captura v57, el 20,09 %. Es la cobertura de la muestra, sin inferir terminaciones, distribución en otras cargas ni ciclos. La prueba local acaba justo antes de PUSHFD, CLI y PUSHAD.

## Inventario comprobado

Se contrastaron [las nueve ventanas](top10.json) con los PE de referencia, sus descripciones históricas v15 y la RAM de la misma cohorte. El décimo conjunto es el adaptador CAS compartido de WIN32K, con 16.578 entradas que no se pueden atribuir a un sitio único. Los diez suman 178.432 entradas (88,54 %). Las nueve ventanas concretas suman 161.854 (80,31 %).

Los valores de espacio siguientes son **condicionales**. Se presupone que se puede mover la continuación inmediatamente después de la plantilla, compactar EA y FLAGS según v58, conservar la selección, las ranuras LOCK y PrepareWrite, y acortar Jcc donde corresponda. En WIN32K se concede además un ahorro hipotético de 2 B en cada máscara vecina. La columna de capacidad incluye esos bytes aún sin certificar. El déficit se refiere a esta plantilla, sin pretender un mínimo para todos los algoritmos.

| Módulo | RVA original | Entradas | B de plantilla | B de capacidad local | B que faltan |
|---|---:|---:|---:|---:|---:|
| NTOS | 356D4 | 42.414 | 100 | 7 | 93 |
| NTOS | 3E3BD | 27.558 | 98 | 5 | 93 |
| WIN32K | C3494 | 25.025 | 107 | 7 | 100 |
| WIN32K | C34F2 | 21.439 | 110 | 7 | 103 |
| NTOS | 3E3B1 | 14.639 | 98 | 5 | 93 |
| WIN32K | C35DB | 13.736 | 110 | 7 | 103 |
| NTOS | 37585 | 6.519 | 100 | 7 | 93 |
| WIN32K | C369F | 5.307 | 110 | 7 | 103 |
| WIN32K | C3470 | 5.217 | 107 | 7 | 100 |

En NTOS, los saltos en 3E3BD y 3E3B1 cambian de destino tras la selección. En 356D0 y 37581 el primer salto se conserva y el segundo cambia dentro del trampolín. Los JMP de 5 B posteriores a los RET de F77EC y F776C carecen de caída desde esos RET. El barrido de referencias no encontró entradas explícitas a esos JMP. Los bytes son remotos y su titularidad no está cerrada.

Se exploraron ramas relativas de 8 y 32 bits, palabras VA y RVA, campos y destinos HIGHLOW, exportaciones, entradas y directorios PE. Cinco aparentes ramas 7F FF nacen dentro de inmediatos de AND. La aparente 7A FE en 37582 pertenece al desplazamiento del salto. Las referencias de la tabla LOCK exigieron conservar las posiciones C346F, C3493 y los tres NOP copiados en 1280E0, 128160 y 1281E0. El inventario también registra referencias a la tabla anterior y RVA empleados como datos. No se da por cerrado el conjunto de entradas calculadas.

## Implementación y pruebas

Para la **variante directa**, los dos MOV anteriores continúan leyendo por separado [ECX+4]. El único cambio en el camino del llamador es el desplazamiento del salto. Las direcciones son RVA hexadecimales sobre la base A0000000.

| Primer JMP | Destino anterior | Destino propuesto | Bytes anteriores | Bytes propuestos |
|---|---|---|---|---|
| C34F1 | 1280E0 | 1280FB | E9 EA 4B 06 00 | E9 05 4C 06 00 |
| C35DA | 128160 | 12817B | E9 81 4B 06 00 | E9 9C 4B 06 00 |
| C369E | 1281E0 | 1281FB | E9 3D 4B 06 00 | E9 58 4B 06 00 |

- [Regresión](regression.json). En Unicorn se compararon 1.536 pares para el salto directo. Por sitio hubo 256 vectores con IF=0 y 256 con IF=1. Coincidieron los ocho registros generales, EFLAGS emulados, orden y tamaño de lecturas y EIP de llegada. Las dos lecturas pudieron devolver datos distintos. Los fragmentos no escribieron memoria.
- **Máscaras**. Se ensayó aparte AND EAX,0xFFFF7FFF → AND AH,0x7F, de 5 a 3 B. En 2.560 comparaciones de cinco sitios, con dos bytes de relleno ejecutados para conservar los destinos y LOCK, coincidieron los estados a la entrada del prefijo. Z3 dio cuatro UNSAT para el resultado y los tres finales con INC, DEC u OR. Ambos AND limpian CF. INC y DEC renuevan las demás banderas aritméticas. OR deja AF indefinida, que solo se comparó empíricamente. El potencial de codificación es de 10 B repartidos. El ensayo conserva la longitud real.
- **Tres contraejemplos SAT**. Con EAX=80000000h puede diferir SF entre el AND y la operación siguiente. Con lecturas 0 y 1 no se puede fusionar la segunda con la primera. Con EBX=0, OR BH,80h produciría otro SF que OR EBX,8000h. Estas diferencias descartan atajos y mantienen abierta la continuidad ante interrupciones de la variante de máscara.
- [Selección en memoria](dispatch-model.json). La plantilla UP con selector de boolean-v25/full/up-win32k.sys tiene entrada 128EB0. La copia activada de performance-v44/sources tiene entrada 9D852. Solo se estableció identidad de las ventanas y trampolines seleccionados entre ambas y la RAM. En la plantilla hipotética se sustituyen tres registros de activación de antiguas guardas por tres escrituras de desplazamiento. No cambia el código previo a la selección ni la ruta nativa en disco. Los seis destinos LOCK permanecen idénticos.
- [Reordenamiento](packed-activation.json). La tabla ocupa 2.736 B antes y después, con 34 páginas y 97 registros. Entre 30 disposiciones de la familia ensayada se escogió la que menos bytes altera dentro de la tabla. Mueve cinco cabeceras y conserva el orden de recorrido por enlaces. El PE hipotético mide 1.260.272 B con checksum válido. Cambian 158 B, incluidos dos de checksum, frente a 841 B en la disposición lineal. Esta reducción de diferencias no libera espacio.
- **Seis pruebas del lector**. Unicorn ejecutó el tramo original de 128F33 a 128F7B desde TEST EAX,EAX después del selector, hasta antes de POPAD. Se inyectaron por separado los resultados 0 y 1 en el modelo de referencia, el lineal y el reordenado. Los tres rechazaron con estado 2 y cero escrituras en destinos para EAX=0. Con EAX=1 terminaron en estado 1, se recorrieron las 34 páginas y las 97 entradas. Se verificaron pila, orden de accesos y todos los bytes mapeados. Las escrituras de byte en destinos pasaron de 294 a 289 durante la inicialización. No se probó la detección de CPU en ese ensayo.

## Límites y prioridad

1. Confirmar que no existan entradas adicionales necesarias a las antiguas guardas que ahora ejecutarían la comprobación inicial. Revisar también los consumidores de las cinco cabeceras desplazadas, incluidos lectores que supongan orden físico. El barrido de VA y RVA fuera de la tabla no encontró referencias explícitas a sus ubicaciones antiguas.
2. Validar la selección y el modelo de carga de la versión instalada, seguridad de las escrituras de inicialización, excepciones, interrupciones y continuidad funcional con el código real. Las pruebas usan memoria plana y no certifican Windows ni MP. El cambio de máscaras permanece separado del salto directo.
3. Medir por separado el salto directo en el banco 386 y después en carga representativa cuando sea admisible. Esta línea no ejecutó PIT. No se atribuyen ciclos por contar instrucciones.
4. Para incorporación íntegra hace falta replantear la plantilla o el bloque contiguo. Ninguna de las nueve ventanas admite la expansión examinada.

## Reproducción

Desde la raíz de nt4-386-audit, con las dependencias locales del proyecto, se ejecutan en este orden los cuatro análisis. Los JSON existentes se cotejan e impiden sobrescribir resultados divergentes. No se generan ejecutables ni se inicia una VM.

```powershell
python -B session-30min-20261212/inline/inline_inventory.py
python -B session-30min-20261212/inline/dispatch_model.py
python -B session-30min-20261212/inline/regression.py
python -B session-30min-20261212/inline/packed_activation.py
```

Durante el desarrollo, un primer lector intentó seguir linealmente bytes omitidos tras el JMP. Se corrigió para detenerse en la primera transferencia y comprobar su destino. No se alteraron las capturas. Los hashes de scripts, datos y modelos se incluyen en los JSON. La reversión del trabajo privado solo requiere descartar esta carpeta de análisis.
