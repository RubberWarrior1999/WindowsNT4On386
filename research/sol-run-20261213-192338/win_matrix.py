"""Extend full original PrepareWrite matrix to direct, EAX11, both. No NT4 delivery."""
from session import *
sys.path.insert(0,str(ROOT/'session-30min-20261212/contracts'))
import helper_matrix as hm
import copy,csv
def main():
 guard(300)
 sites,binding=hm.bind()
 plan=read(ROOT/'astra-nt4-20261213/winpit/am386-dx40/plan.json')
 helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
 counts={};rows=[]
 for site in sites:
  if site['disp']!=4:continue
  ops={x['mode']:x for x in plan['opts']if x['site']==hex(site['site']) and not x['mismatch']}
  machines={}
  for mode in ops:
   s=copy.deepcopy(site)
   op=ops[mode];body=bytes.fromhex(op['body'])
   s['before'][s['prefix']]=body[27:]
   s['before'][s['entry']]=bytes.fromhex(op['src'])[17:22]
   machines[mode]=hm.Integrated(s,'before',helper)
  n=0;bycase={}
  for user in [0,1]:
   for case in hm.CASES:
    for iff in [0,512]:
     for equal in [True,False]:
      state={mode:m.case(user,case,iff,equal)for mode,m in machines.items()}
      baseline=state['stock']
      for mode,v in state.items():
       assert v[:5]==baseline[:5],(hex(site['site']),mode,case,iff,equal)
       if mode=='direct' or baseline[0]!='normal':assert v==baseline
       rows.append(dict(site=hex(site['site']),variant=mode,case=case,user=user,IF=iff,equal=equal,route=v[0],context_sha=hashlib.sha256(v[3]).hexdigest(),page_accesses=len(v[1]),target_ops=v[2],terminal_equal=True,whole_stack_equal=v[5]==baseline[5]))
      bycase[baseline[0]]=bycase.get(baseline[0],0)+1;n+=1
  counts[hex(site['site'])]=dict(inputs=n,variants=list(machines),routes=bycase)
  print(hex(site['site']),counts[hex(site['site'])],flush=True)
 write('win-helper-matrix.json',dict(time=now().isoformat(),original_binding=binding['files'],helper=sha(ROOT/'performance-v56/context-LEA/resident-helper-original.bin'),counts=counts,rows=rows,scope='Full 529-byte helper. Ordinary synthetic PDE/PTE, success or stop before MM/probe/raise. New arms direct/EAX11/both. External handlers not delivered.'))
 source=ROOT/'sol-nt4-20261213/WIN32K-REGISTRO.csv'
 rr=list(csv.DictReader(source.read_text(encoding='utf8').splitlines()))
 for row in rr:
  mode=row['brazo'];row['permisos']='matriz helper original pasa'
  row['if_flags_gpr']='salida y contexto de helper pasan'
  row['seleccion_cpu']='pendiente enlace de activacion'
  row['recuperacion']='IF0 PF condicionado, ver pagefault.json'
  row['exclusion']='UP condicionado, MP pendiente'
  row['sha256_evidencia']=sha(D/'win-helper-matrix.json')
  row['dictamen_sol']='condicionado'
 with (D/'WIN32K-REGISTRO.csv').open('x',newline='',encoding='utf8')as f:
  w=csv.DictWriter(f,fieldnames=list(rr[0]));w.writeheader();w.writerows(rr)
 checkpoint('win-full-helper','WIN32K 1056 estados con auxiliar original, variantes direct/EAX11/both nuevas y referencia. No acceso a destino antes de autorizacion. Recuperacion nativa y seleccion siguen condicionadas.')
if __name__=='__main__':main()

