"""Measure ADD->LEA without presumed benefit; five CPUs, three ESI seeds."""
from superopt_v37 import OUT,ROOT,atomic_json,core,Lemmas35
import benchmark_user_v36 as b
import inspect,sys,json,os
b.OUT=OUT;b.SEEDS=[0,15,0xffffffff];b.__file__=__file__
native=b.original_scope
def scope(seed):
    s=native(seed);s['BENCH']=s['OUT']/('ntvdm37-s'+str(seed))
    code=inspect.getsource(b.prior.build).replace('    if variable:\n','    if False:\n').replace('mov esi,0x3456789a;',f'mov esi,{seed};')
    exec(compile(code,'<v37 complete-window ESI seed>','exec'),s)
    code=inspect.getsource(b.prior.analyze).replace('esi=0x3456789a,',f'esi={seed},')
    exec(compile(code,'<v37 expected ESI seed>','exec'),s);return s
b.scope=scope
exec(compile(inspect.getsource(b.analyze).replace('USER32-timing','NTVDM-3298-timing').replace('EDI_seed=seed','ESI_seed=seed').replace('seed_count=5','seed_count=len(SEEDS)'),'<v37 aggregate>','exec'),b.__dict__)
# A launcher's zero exit is insufficient: private-desktop creation can fail
# before a guest executes. Keep that report and use a fresh attempt label.
exec(compile(inspect.getsource(b.batch).replace("if p.returncode==0:return seed,cpu,str(result)","if p.returncode==0 and result.exists() and json.loads(result.read_text()).get('benchmark_marker')=='0x35b0d00d':return seed,cpu,str(result)"),'<v37 complete guest required>','exec'),b.__dict__)
def build():
    old=bytes.fromhex('83c60f83e6f0');new=bytes.fromhex('8d760f83e6f0');p=Lemmas35().prove(old,new);assert p['proved']
    source=ROOT/'superopt-v36/loaded-payloads/ntvdm.exe'
    atomic_json(OUT/'exact-all-catalog.json',dict(passed=True,rows=[dict(module='ntvdm.exe',rva=0x3298,old=old.hex(),new=new.hex(),source_sha256=core.sha(source.read_bytes()),frequency=56,proof=p)]));b.build()
if __name__=='__main__':
    if sys.argv[1]=='run':scope(int(sys.argv[2]))['run']('shard000',sys.argv[3])
    else:{'build':build,'batch':b.batch,'analyze':b.analyze}[sys.argv[1]]()
