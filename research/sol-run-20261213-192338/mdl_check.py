"""Independent Sol checker for the first pending MDL bank. Closed captures only."""
from session import *
from statistics import median,mean
from collections import defaultdict
import struct,random,math
def main():
 guard(80)
 src=ROOT/'astra-nt4-20261213/mdlpit/am386-dx40'
 run=D/'mdlpit/am386-dx40/r2';pl=read(src/'plan.json');r=read(run/'reports/rom/result.json')
 cpu=r['effective_cpu_model']
 assert [cpu[k]for k in ['family','hz','multiplier']]==pl['profile']
 assert cpu['status']=='OBSERVED' and cpu['two_consecutive_reads_agree'] and cpu['cpu_use_dynarec']==0
 assert cpu['bus_read_directly_from_model'] and cpu['cpu_debug_regs_486']==0
 assert sha(run/'reports/rom/result.json')==read(run/'closed.json')['result']
 raw=(run/'reports/rom/guest-ram.bin').read_bytes()
 traces=[json.loads(x)for x in (run/'boundaries.jsonl').read_text().splitlines()]
 assert len(traces)==624 and len(r['rows'])==312 and r['records_completed']==312
 cells=defaultdict(list);qual=0;err=[]
 for i,(s,w) in enumerate(zip(pl['rows'],r['rows'])):
  assert list(struct.unpack_from('<16I',raw,0x81000+64*i))==w
  n=s['n'];v=s['variant'];va,l,size,off=pl['inputs'][s['seed']]
  assert off==va%4096
  assert size==32+4*(((((l-1)&0xffffffff)+off)>>12)&65535)
  assert w[1:6]==[n,i,v,(size*n)&0xffffffff,0] and w[6]&~16==2 and w[7]==0
  assert w[10:]==[size&65535,8,va-off,l,off,0]
  a,b=traces[2*i:2*i+2]
  assert [a['pc'],b['pc']]==pl['pcs'] and (a['id'],b['id'])==(0,1)
  assert all(z['dir']==8192 and z['cpl']==z['fault']==0 for z in [a,b])
  ticks=(w[8]-w[9])&65535;model=b['tsc']-a['tsc']
  assert 0<ticks==w[0] and 0<model<65536*40000000/1193182
  pit=ticks*40000000/1193182
  if abs(pit-model)>max(350,.03*model):err.append(dict(row=i,pit=pit,model=model))
  if n==8:qual+=1;continue
  key=(n,s['group'],v);assert len(cells[key])==s['rep'];cells[key].append(pit/n)
 assert qual==24 and all(len(v)==4 for v in cells.values())
 rng=random.Random(1341);contrasts=[]
 quant=lambda x,p:sorted(x)[math.ceil(p*len(x))-1]
 for n in [64,256]:
  noise={}
  for v in range(3):
   noise[v]=quant([abs((a+d-b-c)/2)for g in range(12)for a,b,c,d in [cells[n,g,v]]],.95)
  for a,b in [(0,1),(0,2),(1,2)]:
   ds=[mean(cells[n,g,a])-mean(cells[n,g,b])for g in range(12)]
   boot=[median(rng.choices(ds,k=12))for _ in range(10000)]
   m=median(ds);lo=quant(boot,.025);hi=quant(boot,.975);control=max(noise[a],noise[b])
   strong=not err and m>1 and lo>1 and sum(x>0 for x in ds)>=11 and control<m/2
   contrasts.append(dict(n=n,A=pl['names'][a],B=pl['names'][b],saving=m,ci95=[lo,hi],control=control,positive=sum(x>0 for x in ds),strong=strong,paired=ds))
 write('mdl-pit-analysis.json',dict(time=now().isoformat(),source=sha(Path(__file__)),result=sha(run/'reports/rom/result.json'),plan=sha(src/'plan.json'),raw=sha(run/'reports/rom/guest-ram.bin'),trace=sha(run/'boundaries.jsonl'),cpu=cpu,qualified=qual,measured=288,clock_errors=err,contrasts=contrasts,scope='Isolated header arithmetic interval. No allocator, release or NT4 handler. No integration.'))
 print('clock errors',len(err));print([(q['n'],q['A'],q['B'],q['saving'],q['strong'])for q in contrasts])
 checkpoint('mdl-pit','MDL 312 filas verificadas de RAM. Consultar mdl-pit-analysis.json para seis contrastes y puerta de reloj. No coste global de asignacion.')
if __name__=='__main__':main()

