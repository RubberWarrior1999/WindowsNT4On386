"""Validación documental en lectura. Python 3.10 o posterior. No importa el laboratorio."""
from pathlib import Path
import argparse, csv, hashlib, json, re
from collections import Counter
from itertools import product

B = Path(__file__).resolve().parent
R = B.parent
A = R / 'astra-nt4-20261213'
S = R / 'session-30min-20261212'
ANCHOR = '154ec0042ba2495f68e26f54db85df3a7eb913628ef3c8cca88540e44e80197a'

def require(ok, context):
    if not ok:
        raise ValueError(context)

def get(root, key):
    path = (root / key).resolve()
    require(path.is_relative_to(root) and path.is_file(), f'Ruta inválida o ausente: {key}')
    return path

def sha(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        for data in iter(lambda:f.read(1 << 20), b''):
            h.update(data)
    return h.hexdigest()

def j(path):
    return json.loads(path.read_text(encoding='utf8'))

def verify_index(full):
    require(sha(A/'manifest.json') == j(A/'receipt.json')['manifest'] == ANCHOR, 'Manifiesto padre')
    m = j(A/'manifest.json')
    require(len(m)==2395,'Cobertura padre')
    idx = j(B/'NT4-EVIDENCE-INDEX.json')['files']
    for key, data in idx.items():
        p = get(R,key)
        require(p.stat().st_size==data['bytes'] and sha(p)==data['sha256'],key)
        if p.is_relative_to(A) and p.name not in ('manifest.json','receipt.json'):
            require(m[p.relative_to(A).as_posix()]==data['sha256'],key)
    if full:
        for k,v in m.items():
            require(sha(get(A,k))==v,k)
    print('Evidencias verificadas:',len(idx),'| Astra:',len(m) if full else 'índice y manifiesto')
    return idx

def verify_queue(idx):
    q=j(B/'NT4-SOL-QUEUE.json')
    c=j(B/'NT4-OPTIMIZATION-CANDIDATES.json')['candidatos']
    ids=['W1','W2','W3','X1','U1','I1','M1','C1','P1']
    require(q['estado']=='preparada_sin_ejecucion' and not q['authorized'] and not q['programada'],'Autorización')
    require(q['primero']=='W1' and [k['id'] for k in c]==ids,'Orden de fichas')
    t=0; todo=[]
    for b,mins in zip(q['bloques'],[90,75,60,45,60,45,45],strict=True):
        require(b['inicio']==t and b['fin']==t+mins and b['minutes']==mins and not b['authorized'],b['nombre'])
        require([a['id'] for a in b['acciones']]==b['candidatos'],b['id'])
        todo+=b['candidatos']; t+=mins
    require(todo==ids and t==q['total_minutos']==420 and q['solo_cierre_desde']==400,'Tiempo y cobertura')
    for x in c:
        require(not x['admitido'] and all(x[k] for k in ['modelo','contrato','contraejemplo','dependencias','siguiente','pit','aceptar','rechazar','resultado','verificador']),x['id'])
        for k in [x['banco'],x['prototipo'],*x['referencias'],*x['verificador']]:
            p=get(R,k)
            require(k in idx or p==Path(__file__).resolve(),k)
    print('Cola: 7 bloques, 420 min, 9 fichas, 20 min finales de cierre')
    return c

def target(pc, op):
    require(op[0]==0xe9 and len(op)==5,hex(pc))
    return pc+5+int.from_bytes(op[1:], 'little', signed=True)

def win(c):
    folder=A/'winpit/am386-dx40'
    plan=j(folder/'plan.json')
    con=j(folder/'analysis.json')['contrasts']
    require(len(con)==48 and all(t['strong'] for t in con),'WIN resultados')
    rows=list(csv.DictReader((B/'WIN32K-REGISTRO.csv').read_text(encoding='utf8').splitlines()))
    matrix=set(product(['W1','W2','W3'],['stock','direct','eax11','both'],['igual','desigual']))
    require(len(rows)==24 and {(r['caso'],r['brazo'],r['salida']) for r in rows}==matrix,'Matriz')
    for k,source in zip(c[:3],j(S/'branch-input.json')['db'],strict=True):
        x={n:int(v,16) for n,v in k['ubicacion'].items()}
        a=x['desvio']; u=x['via']; tag=hex(x['rva'])
        require(a+1==x['rva'] and k['historial']['entradas']==source['entries'],tag)
        require([int(source[p],16)-0xa0000000 for p in ('site','via','dest')]==[a,u,x['prefijo']],tag)
        require(x['retorno']==u+71 and x['prefijo']==u+27 and x['consumidor']==a+5,tag)
        opts=[z for z in plan['opts'] if z['site']==tag]
        require(len(opts)==8 and len([t for t in con if t['site']==tag])==16,tag)
        for z in opts:
            s=bytes.fromhex(z['src']); b=bytes.fromhex(z['body'])
            direct=z['mode'] in ('direct','both')
            require(target(a,s[17:22])==(x['prefijo'] if direct else u),tag)
            require(b[0]==0x90 and target(u+1,b[1:6])==x['prefijo'] and target(u+118,b[-5:])==a+5,tag)
            require(s[22:25].hex()=='8bd875' and a+9==x['jne_no'] and a+9+int.from_bytes(s[25:26],'little',signed=True)==x['jne_si'],tag)
            require(int(z['taken'],16)==0xa0000000+x['jne_si'],tag)
            for field,code in [('lectura','3b07'),('escritura','8917'),('segunda_lectura','8b17' if z['mode'] in ('eax11','both')else '8b07')]:
                off=x[field]-u
                require(b[off:off+2].hex()==code,(tag,field))
        for r in rows:
            if r['caso']!=k['id']:continue
            ok=r['salida']=='igual'
            require([int(r[field],16) for field in ('rva','lectura_rva','segundo_acceso_rva','jne_destino')]==[x['rva'],x['lectura'],x['escritura' if ok else 'segunda_lectura'],x['jne_no' if ok else 'jne_si']],r)
    print('WIN32K: 24 filas, 3 cadenas y ambos destinos de JNE comprobados')

def checks():
    d=j(A/'crosscheck.json')
    require([sum(b[k]for b in d['banks']) for k in ('qualified','timed','contrasts','gate_pass')]==[220,4128,112,108],'Recuentos PIT')
    require(len(d['enumerated'])==14 and all(x['ties']==1 for x in d['enumerated']),'Óptimos')
    require(sum(g['execution_count'] for g in j(A/'differential.json')['results'])==11520,'Diferenciales')
    suffix=j(A/'suffix.json')
    require(suffix['entry_flags_xor_gap5']=={'0x80':128} and len(suffix['faults'])==32,'Cortes')
    dll=j(A/'dll.json'); sites=Counter(s['class_']for r in dll['rows']for s in r['sites'])
    require(len(dll['rows'])==368 and dll['all_files']==397 and sites==dict(export_or_entry=14,relocated_pointer=73,inside_other_instruction=532,unresolved=242),'DLL')
    d=j(A/'user-coverage.json')
    require(len(d['gates'])==24 and all(g['predicted_skip'] for g in d['gates']) and len(d['reconciled'])==179,'Guardas')
    fp=A/'mdlpit/am386-dx40'; m=j(fp/'plan.json')
    for k,h in [('template/'+m['bios'].replace('\\','/'),'rom_sha'),('template/86box.cfg','cfg_sha'),('payload.bin','payload_sha'),('boundaries.txt','targets')]:
        require(sha(get(fp,k))==m[h],k)
    require(Counter(r['n']for r in m['rows'])=={8:24,64:144,256:144} and j(A/'mdl386-coordinator.json')['status']=='DEFERRED','MDL')
    # Testigos conservados. En serie el segundo lector recibe el valor instalado por el primero.
    s=j(A/'cas64.json')['schedules'][1]
    possible=[[[1,2],[3,4],[3,4]],[[5,6],[1,2],[5,6]]]
    require(len(s['witnesses'])==2 and all(w['result'] not in possible and w['result'][-1]==w['schedule'][-1][-1] for w in s['witnesses']),'CAS64')
    life=j(A/'boundaries.json')['lifetimes']
    require(all(sum(p['results'].values())==35 for p in life['summary']),'Historias de vida')
    for w in life['witnesses']:
        e=w['events']
        require(''.join(x for x in e if x in 'RACD')=='RACD' and ''.join(x for x in e if x in 'FNV')=='FNV',e)
        if w['type']=='stale':require(e.index('R')<e.index('F')<e.index('C'),e)
        if w['type']=='revoked':require(e.index('V')<e.index('C'),e)
    print('PIT, DLL, variante final XADD, plan MDL y testigos de CAS64 y vida comprobados')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--completo',action='store_true')
    args=p.parse_args()
    rec=j(B/'receipt.json')
    require(sha(B/'manifest.json')==rec['sha256'],'Sello de Sol')
    m=j(B/'manifest.json')['files']
    require(len(m)==rec['count'],'Recuento de Sol')
    for key,digest in m.items():require(sha(get(B,key))==digest,key)
    for name in m:
        if name.endswith('.md') and '/' not in name:
            for dest in re.findall(r'\]\(([^)]+)\)',(B/name).read_text(encoding='utf8')):
                get(R,B.name+'/'+dest)
    idx=verify_index(args.completo)
    win(verify_queue(idx))
    checks()
    print('OK. Solo lectura. Sin iniciar VM ni coordinador.')
if __name__=='__main__':main()

