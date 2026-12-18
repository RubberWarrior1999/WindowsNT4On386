"""Independent local session 2026-12-12. No imports run an earlier coordinator."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent.parent))
from v59_common import ROOT, REF, PARENT, read, sha, put, pe, os, struct, hashlib, WORK, LOCK, utcnow, append_bytes, json, datetime, timezone, timedelta
import v59_common as prior
OUT=Path(__file__).resolve().parent
PREVIOUS=prior.OUT
START=datetime.fromisoformat("2026-12-12T22:49:06+00:00")
CLOSE=START+timedelta(minutes=27)
END=START+timedelta(minutes=30)
LATEST=CLOSE-timedelta(minutes=5)
def emit(name,val):put(OUT/name,(json.dumps(val,indent=2)+'\n').encode())
def mutable(name,val):
    p=OUT/name;t=p.with_suffix('.tmp');t.write_text(json.dumps(val,indent=2)+'\n');t.replace(p)
def experiment_window_open():return START<=datetime.now(timezone.utc)<CLOSE
def require_work_window(label,seconds=30,native=False):
    t=datetime.now(timezone.utc)
    assert START<=t and t+timedelta(seconds=seconds)<CLOSE and (not native or t<LATEST),(label,t)
    print(t.isoformat(),label,flush=True)
def budget(n=0):
    import shutil
    b=read(OUT/'start.json')['preflight']
    assert b['combined_bound']+sum(x.stat().st_size for x in OUT.rglob('*') if x.is_file())+n<14_900_000_000
    assert shutil.disk_usage(OUT).free-n>35_000_000_000
def resume():
    require_work_window('verify')
    ck=read(PREVIOUS/'checkpoints/latest.json')
    assert sha(ROOT/ck['checkpoint'])==ck['sha256']=='f3eaedb2af6ae7bde2eda31f33ddc73556a07e298ee9b26a9ecc65a018cb601b'
    m=read(ROOT/ck['checkpoint'])
    for f in m['artifacts']:
        assert sha(ROOT/f['stored_content'])==f['sha256']
    assert sha(ROOT/m['latest_working_disk_checkpoint'])==m['latest_working_disk_checkpoint_sha256']
    assert read(PREVIOUS/'EA-FLAG-gap4-resource-wait.json')['state']=='COMPLETED'
    assert not LOCK.exists()
    emit('start.json',dict(start_UTC=START.isoformat(),close_experiments_UTC=CLOSE.isoformat(),deadline_UTC=END.isoformat(),latest_native_start_UTC=LATEST.isoformat(),parent=ck,verified_cas=len(m['artifacts']),preflight=prior.budget(200_000_000,True),time_UTC=utcnow(),protected_PE_write=False,disks_used=False))
    append_bytes(ROOT/'INTERRUPTIONS.md','S30-20261212',"\n\nS30-20261212. El estado v59 conserva ACTIVE tras el vencimiento del 11 dic. Causa de la discontinuidad desconocida. Ultimo checkpoint verificado parent2218-verified-gap4-384-positive, CAS "+str(len(m['artifacts']))+". No se reinician sus procesos. Sesion independiente autorizada 12 dic, 22:49:06-23:19:06 UTC.\n")
    append_bytes(ROOT/'CURRENT-STATE.md','S30-20261212',"\n\nS30-20261212. Nueva sesion independiente en session-30min-20261212, 22:49:06 UTC, cierre tecnico 23:16:06 UTC. Auditoria, contratos, espacio original y regresion XADD. Solo bancos de componentes, sin tocar WORK ni versiones anteriores.\n")
if __name__=='__main__':resume()
