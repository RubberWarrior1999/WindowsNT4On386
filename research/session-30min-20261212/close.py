"""Seal existing local artifacts only. No experiment or coordinator launch."""
from record import *
label='S30-FINAL-20261212'
append_bytes(ROOT/'INTERRUPTIONS.md',label,'\n\n'+label+' '+utcnow()+'\nDiscontinuidad de hora observada entre 23:07 y 23:31 UTC, causa desconocida. Vencimiento previsto 23:19:06 UTC. Ultimo checkpoint S30-XADD-20261212, ultimo banco terminado 23:03:54 UTC. Consulta de solo lectura de catalogo coincidió con deteccion tardia, descartada. Sin reinicio ni extension de ensayos. Se procede solo al cierre documental y verificacion de integridad.\n')
record(label,'Sesion cerrada fuera de plazo. session-30min-20261212/SESSION-30MIN-FINAL.md. Dos coordinadores completados. 267/275 ventanas identificadas. PIT de tres saltos WIN32K ~12 ciclos, XADD gap5 ~3 y gap19 ~9. Ocho negativos de solapamiento para gap19. Sin cambios de PE ni WORK. Priorizar validacion NT4 del salto y gap5 si se autoriza otra sesion. No reanudar los bancos.',True)
manifest=OUT/(label+'.json')
for f in read(OUT/'S30-XADD-20261212.json')['files']:assert sha(OUT/f['path'])==f['sha256']
emit('receipt.json',dict(time_UTC=utcnow(),manifest=manifest.name,manifest_sha256=sha(manifest),report_sha256=sha(OUT/'SESSION-30MIN-FINAL.md'),count=len(read(manifest)['files']),checkpoint_valid=True,coordinators_closed=True,root_log_hashes={n:sha(ROOT/n)for n in ['CURRENT-STATE.md','INTERRUPTIONS.md']},deadline_met=False))
print(read(OUT/'receipt.json'))
