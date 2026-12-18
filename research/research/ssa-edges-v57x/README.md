# Regresión SSA de estados de aristas

La unión considera el estado **actual de cada arista predecesora**. Un estado
anterior de esa misma arista no constituye otra entrada de ejecución. La prueba
`late-predecessor-recompute` reproduce la pérdida con el algoritmo anterior y
comprueba que la implementación corregida conserva la relación DIV.

Ejecutar `python test_ssa_division_v57x.py validation.json` desde esta carpeta.
Se comprueban también entradas que eluden DIV, raíces interiores, CDQ,
PUSH/POP y la invalidación ante escrituras explícitas y STOSD.

Este paquete es aditivo: no sobrescribe revisiones ni validaciones anteriores.
No traslada offsets, costes, permisos de integración ni excepciones de pruebas
de CPU. Los resultados se limitan al CFG de raíces conocidas; las entradas
indirectas, los eventos de memoria, las excepciones y la estabilidad requieren
certificación local. Conservar DIV/IDIV y sus caminos #DE.
