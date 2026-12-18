"""USER32 whole-window PIT: original and effective 386 against no-IMUL."""
from superopt_v37 import ROOT,atomic_json,core,Lemmas35
import benchmark_user_v36 as b
import inspect,sys,json,os
OUT=ROOT/'superopt-v38';OUT.mkdir(exist_ok=True)
b.OUT=OUT;b.__file__=__file__;native=b.original_scope
def scope(seed):
    s=native(seed);s['BENCH']=s['OUT']/('layers38-s'+str(seed));return s
b.scope=scope
exec(compile(inspect.getsource(b.batch).replace("if p.returncode==0:return seed,cpu,str(result)","if p.returncode==0 and result.exists() and json.loads(result.read_text()).get('benchmark_marker')=='0x35b0d00d':return seed,cpu,str(result)"),'<v38 guest completion required>','exec'),b.__dict__)
def build():
    new=bytes.fromhex('8d047f01c08d3cbf83c004');rows=[]
    for label,oldhex in [('original','8bc76bc0066bff0583c004'),('effective386','8bc76bc0068d3cbf83c004')]:
        old=bytes.fromhex(oldhex);proof=Lemmas35().prove(old,new);assert proof['proved']
        rows.append(dict(module='user32.dll-'+label,rva=0x222fc,old=oldhex,new=new.hex(),source_sha256=core.sha((ROOT/'superopt-v37/loaded-payloads/user32.dll').read_bytes()),frequency=None,proof=proof,contract='full GPR state and defined final flags; register-only; no runtime closure certificate inherited'))
    atomic_json(OUT/'exact-all-catalog.json',dict(passed=True,rows=rows));b.build()
if __name__=='__main__':
    if sys.argv[1]=='run':scope(int(sys.argv[2]))['run']('shard000',sys.argv[3])
    else:{'build':build,'batch':b.batch,'analyze':b.analyze}[sys.argv[1]]()
