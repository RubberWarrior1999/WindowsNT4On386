# WIN32K CMPXCHG, punto de control de las 22:59 UTC

En la primera inspección se rechazó la hipótesis de un único salto a prefijo para los cinco sitios. El primer intento de bindings.py acabó con AssertionError en la arista externa. En C34F1, C35DA y C369E el salto llega a un NOP de la tabla LOCK antes de otro JMP. El verificador definitivo conserva esos bytes y verifica la tabla de seis entradas. La rama de compactación previa a la entrada se mantiene separada.

bindings.json liga la captura de 201.535 entradas y los 5 sitios activos de WIN32K. Diez comparaciones de Z3 pasan en proofs.json y 1.020 pares se comparan en regression.json, incluidos diez controles de interferencia fuera de dominio. El helper se modeló con retorno normal en esa ejecución. No se ha cambiado el PE, el dispositivo de almacenamiento o la VM.

La obligación siguiente es ejercitar el cuerpo residente del helper en un modelo de permisos local con límites definidos para los servicios del sistema. Se mantienen pendientes la cobertura de uso nativo, las interrupciones y la recuperación completa.
