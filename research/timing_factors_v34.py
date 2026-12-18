"""Measured full actual windows for the seven additional requested factors."""
import superopt_real_bench_v31 as refbench
from superopt_v34 import *
import inspect,struct,statistics
b=refbench.b;b.BENCH=DEST/'factor-bench';BASE=0x30000
CASES=[(6,'user32.dll',0x222fc),(12,'up-win32k.sys',0x13a58),(14,'user32.dll',0xdc61),(20,'ntdll.dll',0x10bc9),(24,'ntfs.sys',0xfba),(76,'ntdll.dll',0xf3cb),(384,'videoprt.sys',0x4ab)]
catalog=json.loads((DEST/'candidates.json').read_text());ROWS=[]
for k,module,rva in CASES:
    r=next(r for r in catalog if r['module']==module and r['location']==rva);eligible=[a for a in r['alternatives'] if a['bytes_saved']>0]
    assert eligible;best=min(eligible,key=lambda a:(reference.estimate(bytes.fromhex(a['new'])),a['bytes']))
    assert prove34(bytes.fromhex(r['old']),bytes.fromhex(best['new']))['proved']
    ROWS.append(dict(name=module+'-'+hex(rva)+'-factor'+str(k),path=module,rva=rva,multiplier=k,old=r['old'],new=best['new'],chosen_to_measure_by_heuristic=True))
for name in ['build','summary','analyze']:
    source=inspect.getsource(getattr(refbench,name)).replace('range(16)','range(8)').replace('SUPEROPT31-real-','SUPEROPT34-factors-')
    if name=='build':
        source=source.replace('for case,r in enumerate(ROWS):',"for case,r in enumerate(ROWS):\n  target=BASE+(r['rva']&15)")
        source=source.replace('BASE+off','target+off').replace('call {BASE}','call {target}')
    exec(compile(source,'<v34-factor-PIT-'+name+'>','exec'),globals())
if __name__=='__main__':
    if len(sys.argv)==1:build()
    elif sys.argv[1]=='analyze':analyze()
    else:
        import boot_86box_private_v14 as h
        name=sys.argv[1];sys.argv=[sys.argv[0],'SUPEROPT34-factors-'+name,'90'];h.main(vm_dir=b.BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker']=='0x24b0d00d',cpu_label=name)
