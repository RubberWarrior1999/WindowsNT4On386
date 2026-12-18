from v51_common import *
import storage_v50 as storage
import shutil,subprocess

def main():
    assert not(OUT/'active-vm.lock').exists()
    names=['GDI-contract386-r1','GDI-contract386-r2','GDI-actual-debug386-r1','DD-IME386-r1','StreetChaves386-r1','StreetChaves486-r1']
    rows=[];free=shutil.disk_usage(ROOT).free;assert free>25_033_554_432
    for i,name in enumerate(names):
        path=OUT/name/'reports/run/guest-ram.bin';assert path.exists()
        before=sha(path);size=storage.physical(path)
        result=subprocess.run(['compact.exe','/C','/I','/Q',str(path)],capture_output=True)
        put(OUT/'compression-r2'/('%02d.txt'%i),result.stdout+result.stderr)
        assert sha(path)==before
        rows.append(dict(path=str(path.relative_to(ROOT)),sha256=before,physical_before=size,
            physical_after=storage.physical(path),logical=path.stat().st_size,returncode=result.returncode))
    emit('closed-evidence-compression-r2.json',dict(files=rows,global_free_initial=free,
        global_free_final=shutil.disk_usage(ROOT).free,
        measured_data_bytes_reduced=sum(r['physical_before']-r['physical_after']for r in rows),
        byte_identity_verified=True,no_active_image_compressed=True,no_unique_evidence_deleted=True))
    print('Closed RAM compressed, SHA unchanged; bytes reduced',sum(r['physical_before']-r['physical_after']for r in rows),flush=True)

if __name__=='__main__':main()
