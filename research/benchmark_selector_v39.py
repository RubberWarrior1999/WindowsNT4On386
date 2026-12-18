"""Six complete USER32 windows, five CPUs, three arithmetic seeds, two boots."""
from selector_audit_v39 import OUT,ROOT
import benchmark_user_v36 as b
import inspect,sys
b.OUT=OUT;b.SEEDS=[0,0x7fffffff,0xffffffff];b.__file__=__file__;native=b.original_scope
def scope(seed):
    s=native(seed);s['BENCH']=s['OUT']/('selector39-s'+str(seed))
    code=inspect.getsource(b.prior.build).replace('    if variable:\n','    if False:\n')
    for reg,value in [('eax','0x12345678'),('ecx','0x23456789'),('edx','0xfedcba98'),('edi','2')]:code=code.replace('mov '+reg+','+value+';',f'mov {reg},{seed};')
    exec(compile(code,'<v39 complete-window arithmetic inputs>','exec'),s)
    code=inspect.getsource(b.prior.analyze)
    for reg,value in [('eax','0x12345678'),('ecx','0x23456789'),('edx','0xfedcba98'),('edi','2')]:
        assert reg+'='+value+',' in code;code=code.replace(reg+'='+value+',',f'{reg}={seed},')
    exec(compile(code,'<v39 independent expected outputs>','exec'),s);return s
b.scope=scope
exec(compile(inspect.getsource(b.analyze).replace('USER32-timing','selector-timing').replace('EDI_seed=seed','arithmetic_seed=seed').replace('seed_count=5','seed_count=len(SEEDS)'),'<v39 aggregate>','exec'),b.__dict__)
exec(compile(inspect.getsource(b.batch).replace("if p.returncode==0:return seed,cpu,str(result)","if p.returncode==0 and result.exists() and json.loads(result.read_text()).get('benchmark_marker')=='0x35b0d00d':return seed,cpu,str(result)"),'<v39 actual guest pass required>','exec'),b.__dict__)
if __name__=='__main__':
    if sys.argv[1]=='run':scope(int(sys.argv[2]))['run']('shard000',sys.argv[3])
    else:{'build':b.build,'batch':b.batch,'analyze':b.analyze}[sys.argv[1]]()
