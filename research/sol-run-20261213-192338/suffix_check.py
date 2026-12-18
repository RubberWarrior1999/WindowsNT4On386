from session import *
from statistics import median,mean
from collections import defaultdict,Counter
import random,math,struct
M=(1<<32)-1
def flags(x,b=1):
    v=(x+b)&M
    sx=x-2**32 if x>=2**31 else x
    sb=b-2**32 if b>=2**31 else b
    return 2|int(x+b>M)|(4 if (v%256).bit_count()%2==0 else 0)|(16 if (x&15)+(b&15)>15 else 0)|(64 if v==0 else 0)|((v>>24)&128)|(2048 if not -2**31<=sx+sb<2**31 else 0)
def quant(v,p):return sorted(v)[math.ceil(p*len(v))-1]
def contrast(cells,n,options,comparisons):
    rng=random.Random(1341)
    groups=sorted(set(k[1] for k in cells if k[0]==n))
    assert groups==list(range(12))
    estimates={};noise={}
    for k in options:
        control=[]
        for g in groups:
            a,b,c,d=cells[(n,g,k)]
            control.append(abs((a+d-b-c)*0.5))
        noise[k]=quant(control,.95)
        estimates[k]=median(mean(cells[(n,g,k)]) for g in groups)
    out=[]
    for a,b in comparisons:
        delta=[mean(cells[(n,g,a)])-mean(cells[(n,g,b)]) for g in groups]
        boot=[median(rng.choices(delta,k=len(delta)))for _ in range(10000)]
        lo=quant(boot,.025);hi=quant(boot,.975);med=median(delta)
        pos=sum(x>0 for x in delta)
        out.append(dict(A=a,B=b,delta_A_minus_B=med,ci95=[lo,hi],p95_control=max(noise[a],noise[b]),positive=pos,strong=med>1 and lo>1 and pos>=11 and max(noise[a],noise[b])<med/2,samples=delta))
    return dict(n=n,fixture_inclusive=estimates,control_abs_p95=noise,comparisons=out)

def main():
 guard(80)
 f=D/'suffixpit/am386-dx40';pl=read(f/'plan.json');r=read(f/'r1/reports/rom/result.json')
 t=[json.loads(x)for x in (f/'r1/boundaries.jsonl').read_text().splitlines()]
 assert r['marker']=='0x57f1d00d' and len(t)==400 and len(r['rows'])==200
 cpu=r['effective_cpu_model'];assert cpu['status']=='OBSERVED' and cpu['family']=='am386dx' and cpu['hz']==40000000 and cpu['multiplier']==1 and cpu['cpu_use_dynarec']==0
 raw=(f/'r1/reports/rom/guest-ram.bin').read_bytes()
 cells=defaultdict(list);qual=0
 for i,(s,w)in enumerate(zip(pl['rows'],r['rows'])):
  assert list(struct.unpack_from('<16I',raw,0x81000+i*64))==w
  n=s['n'];k=s['variant'];x=s['seed'];name=pl['opts'][k]['name']
  assert w[1:4]==[n,i,k] and w[4]==(x*n)&M and w[5]==w[15]==0
  assert w[6:8]==[0x400000,(x+1)&M] and w[10:15]==[0x33445566,0,flags(x),0x90000800,x]
  a,b=t[2*i:2*i+2]
  assert [a['pc'],b['pc']]==pl['pcs'] and (a['id'],b['id'])==(0,1)
  assert all(z['dir']==8192 and z['cpl']==z['fault']==0 for z in [a,b])
  pit=w[0]*40000000/1193182;model=b['tsc']-a['tsc']
  assert 0<w[0]==(w[8]-w[9])&65535 and 0<model<65536*40000000/1193182
  assert abs(pit-model)<=max(350,.03*model)
  if n==8:qual+=1;continue
  cells[n,s['group'],name].append(pit/n)
 assert qual==8 and all(len(x)==4 for x in cells.values())
 results=[contrast(cells,n,['NT_active','suffix_only'],[('NT_active','suffix_only')])for n in [64,256]]
 write('suffix-pit-analysis.json',dict(time=now().isoformat(),source=sha(Path(__file__)),plan=sha(f/'plan.json'),result=sha(f/'r1/reports/rom/result.json'),raw=sha(f/'r1/reports/rom/guest-ram.bin'),qualified=8,measured=192,cells=results,scope='Final isolated, intact selected prefix and original helper, ROM CPL0 IF0. No system performance claim.'))
 print(results)
 checkpoint('suffix-pit','XADD final aislado nuevo banco de200filas calificado. Ver suffix-pit-analysis.json. Prefijo y retorno al auxiliar intactos.')
if __name__=='__main__':main()
