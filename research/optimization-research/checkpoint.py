"""Content hashes of closed experimental outputs. Nothing from active run folders."""
from astra import *
def save(label,summary):
    guard('checkpoint '+label,5)
    excluded={'checkpoints','queue.json','clock486','intel','extra','mdls','xplans','extended'}
    files=[]
    for f in sorted(D.rglob('*')):
        n=f.relative_to(D).as_posix()
        if not f.is_file() or n.split('/')[0] in excluded or f.name.endswith('-coordinator.json') or f.name.endswith('.tmp'):continue
        files.append(dict(path=n,size=f.stat().st_size,sha256=sha(f)))
    rec='checkpoints/'+label+'.json'
    emit(rec,dict(time=utcnow(),summary=summary,files=files,excluding=sorted(excluded),deadline=END.isoformat(),prior=sha(S/'receipt.json')))
    assert all(sha(D/x['path'])==x['sha256'] for x in files)
    append_bytes(ROOT/'CURRENT-STATE.md','ASTRA60-'+label,'\n'+utcnow()+' '+summary+'\n'+rec+' SHA256 '+sha(D/rec)+'\n')
    print(len(files),sha(D/rec))
if __name__=='__main__':
    save(sys.argv[1],sys.argv[2])
