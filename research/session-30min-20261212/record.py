from lab import *
def record(label,body,complete=False):
    exclude={'win32k-redirect-PIT','inline','audit','contracts','branch-status.json','preflights'} if not complete else set()
    if complete:
        assert not LOCK.exists() and read(OUT/'coordinator.json')['state']=='COMPLETED'
        assert read(OUT/'branch-status.json')['state'] in ('COMPLETED','REVIEW_NO_REPLAY')
    append_bytes(ROOT/'CURRENT-STATE.md',label,'\n\n'+label+' '+utcnow()+'\n'+body+'\n')
    files=[]
    for p in sorted(OUT.rglob('*')):
        path=p.relative_to(OUT)
        if not p.is_file() or path.parts[0] in exclude or p.name.endswith('.tmp') or p.name==label+'.json' or p.name=='receipt.json':continue
        files.append(dict(path=path.as_posix(),sha256=sha(p),size=p.stat().st_size))
    assert all(sha(OUT/x['path'])==x['sha256'] for x in files)
    emit(label+'.json',dict(time_UTC=utcnow(),label=label,files=files,state=body,bytes=sum(x['size']for x in files),excluded=sorted(exclude),closure=complete,protected_PE_changed=False))
    print(label,len(files),sha(OUT/(label+'.json')),flush=True)
if __name__=='__main__':
    record('S30-XADD-20261212','XADD banco ROM finalizado. 4 pruebas SMT, 8 calificaciones y 768 muestras PIT. Medianas gap5 3.012 y 2.996, gap19 8.970 y 9.003 ciclos. No sumar. Pendiente demostrar propiedad de posiciones de pila y validar retornos de gap19. Apartado WIN32K en trabajo independiente, ver branch-status.json. No duplicar bancos ni tocar WORK.')
