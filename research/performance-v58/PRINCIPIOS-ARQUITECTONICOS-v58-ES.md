# Principios para investigar Windows 2000 y XP386

Estos resultados aportan metodología. No transfieren binarios, offsets,
estructuras, certificados ni cifras temporales de NT4 a otros kernels.

1. Auditar por separado el código original, las adaptaciones, los bytes en disco,
   la inicialización y las rutas residentes realmente seleccionadas. Contar las
   entradas dinámicas antes de priorizar instrucciones incompatibles disponibles.
2. Probar vivacidad individual de registros y FLAGS. Una preparación de dirección
   puede simplificarse cuando la operación posterior redefine las FLAGS antes de
   cualquier consumo y las FLAGS originales ya están guardadas correctamente.
3. Usar identidades booleanas sobre la selección de bits. Para una máscara m,
   `(F & ~m) | (N & m)` equivale a `F ^ ((N ^ F) & m)`; su conveniencia depende
   de la pila privada, el orden de accesos, alias, excepciones y el código real.
4. Revisar los segmentos implícitos. Reasignar una dirección desde EBP a EBX
   cambia SS por DS. Un ahorro de bytes no justifica asumir descriptores iguales.
5. Medir dentro de la vida útil del objeto. Una copia de un contexto después del
   retorno puede observar reutilización legítima de pila. Capturarlo mientras vive
   evita imponer una obligación de conservar memoria ya liberada.
6. Tratar las excepciones no continuables mediante los mecanismos nativos de
   desenrollado. Preservar sus marcas; nunca corregir un banco borrando garantías.
7. Verificar que cada versión pueda depurarse y continuar. Distintos pasos y
   temporales son compatibles con una optimización válida; las pérdidas de FLAGS,
   atomicidad, integridad o recuperación sí constituyen defectos.
8. Separar compactación, huecos aislados y espacio PE realmente reutilizable.
   Mantener llamadas y direcciones de rutas alternativas puede simplificar el
   contrato, pero la colocación inline exige cerrar referencias y propiedad.
9. Identificar generaciones MDL con contexto, propietario y vida útil. Equilibrar
   contadores o encontrar el mismo puntero en una liberación no cierra una identidad
   censurada ni prueba una fuga.
10. Medir cada combinación directamente y conservar los resultados nulos. Tres
    bytes menos no produjeron aceleración en CompareExchange64 de este banco.
    Tampoco se suman ahorros de alternativas excluyentes o costes superpuestos.

La atomicidad debe derivarse del contrato de cada sistema: CPU efectiva,
procesadores, estado de interrupciones, publicación, permisos, proveedores y
linearización. La igualdad aritmética por sí sola no sustituye esas obligaciones.
