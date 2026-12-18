"""Lossless NTFS compression of closed v51 evidence; no archives or deletion."""
from v51_common import *
import storage_v50 as storage
import shutil,subprocess,time

def main():
    closed=['SHELL-lifecycle386-r1','SHELL-lifecycle386-r2','AddRef-timing-periodic386-r2','AddRef-timing-quiet386-r1','AddRef-exception386-r2']
    paths=[]
    for name in closed:
        folder=OUT/name
        assert (folder/'reports/run/result.json').exists(),'Compression requires a closed, reported cohort'
        paths.extend(p for p in [folder/'reports/run/guest-ram.bin',folder/'lifecycle-events.jsonl']if p.exists())
    rows=[];initial=shutil.disk_usage(ROOT).free
    assert initial-max(p.stat().st_size for p in paths)>25_000_000_000
    for number,path in enumerate(paths):
        assert path.resolve().is_relative_to(OUT.resolve())and path.parts[-1]in ['guest-ram.bin','lifecycle-events.jsonl']
        before=sha(path);size=storage.physical(path)
        result=subprocess.run(['compact.exe','/C','/I','/Q',str(path)],capture_output=True)
        put(OUT/'compression-r1'/('%02d.txt'%number),result.stdout+result.stderr)
        after=sha(path);assert before==after,'Compressed evidence integrity changed'
        row=dict(path=str(path.relative_to(ROOT)),sha256=before,logical=path.stat().st_size,
            physical_before=size,physical_after=storage.physical(path),returncode=result.returncode,
            verified_byte_identity=True,closed_cohort=True)
        rows.append(row);print(path.parent.parent.name,path.name,size,'->',row['physical_after'],'bytes; SHA unchanged',flush=True)
    emit('closed-evidence-compression-r1.json',dict(files=rows,global_free_initial=initial,
        global_free_final=shutil.disk_usage(ROOT).free,
        measured_data_bytes_reduced=sum(r['physical_before']-r['physical_after']for r in rows),
        active_disks_or_running_VM_files_compressed=False,original_protected_evidence_modified=False,
        copies_created=0,unique_evidence_deleted=0,hashes_before_after_verified=True))

if __name__=='__main__':main()
