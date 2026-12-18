"""Compress closed result streams and RAM; leave sparse disks untouched."""
from storage_v50 import *


def main():
    lower_own_priority()
    for cohort in ['timing-control386-r1','timing-observer386-r1']:
        assert read(OUT/(cohort+'-result.json'))['final_state'][2]==0x43b0d00d
    targets=[]
    for p in OUT.rglob('*'):
        if p.is_file() and 'vm'not in p.relative_to(OUT).parts and p.stat().st_size>=262144:
            if p.suffix.lower()in['.json','.jsonl','.log','.txt','.exe','.obj','.bin']:
                targets.append(p)
    rows=[]
    for p in sorted(targets):
        digest=sha(p);before=physical(p)
        result=subprocess.run(['C:\\Windows\\System32\\compact.exe','/C','/I','/Q','/F',str(p)],
                              capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        assert result.returncode==0 and sha(p)==digest
        rows.append(dict(path=str(p.relative_to(ROOT)),sha256=digest,physical_before=before,physical_after=physical(p)))
    emit('result-compression.json',dict(files=rows,all_hashes_verified=True,files_deleted=0,
         sparse_disks_not_recompressed=True,protected_parent_files_modified=0))
    inventory('after-result-compression')
    print('Closed streams / RAM compressed with byte hashes verified:',len(rows),flush=True)


if __name__=='__main__':main()
