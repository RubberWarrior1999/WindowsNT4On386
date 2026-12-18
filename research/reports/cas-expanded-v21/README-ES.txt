Busqueda ampliada de CAS en NT4

halncr.dll 0x3612: AND
ndistapi.sys 0x3a8: XCHG
ndistapi.sys 0x43a: XCHG
ndistapi.sys 0x854: XCHG
ndistapi.sys 0x96c: XCHG
ndistapi.sys 0xb2c: XCHG
ndistapi.sys 0xd29: XCHG

1.344 casos semánticos, 896 con escrituras concurrentes simuladas. Candidatos no integrados.
HALNCR: EAX/ECX se sobrescriben antes de usarse; las banderas se redefinen antes de observarse.
NDISTAPI: bucle de intercambio incondicional; se conserva EAX anterior y las banderas del CAS exitoso.
Requieren selector de CPU, conservación nativa >=486, relocaciones, contrato de fallos y pruebas de controlador.
Se encontraron además 14 llamadas de kernel: 10 posibles BTS bit 15, 1 posible OR de máscara de 16 bits;
requieren demostrar propiedad y vigencia de los objetos. Tres CAS son condicionales y deben conservarse.
No es una prueba exhaustiva de llamadas resueltas dinámicamente ni de todos los protocolos de escritura.
