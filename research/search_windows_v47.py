"""Bounded whole-window synthesis with NT4-specific liveness and exact encoding."""
from v47_common import *
import synth_multiply_v45 as prior,inspect
from audit_increment_v17 import Flow
from audit_atomic_folds import flags_dead

def main():
    engine=prior.engine;engine.OUT=OUT/'SMT-search'
    catalog=read(V45/'multiply-catalog.json');chosen=[];seen=set();flows={};results=[]
    for name in ['gdi32.dll','win32k.sys','ntoskrnl.exe','ntdll.dll']:
        pool=[r for r in catalog['rows']if r['module']==name and r.get('alternatives') and len(bytes.fromhex(r['old']))>=8 and not r.get('interior_static_references') and not r.get('window_fixups')]
        for r in pool:
            if r['old']in seen:continue
            seen.add(r['old']);chosen.append(r)
            if sum(x['module']==name for x in chosen)>=2:break
    for r in chosen:
        name=r['module'];source=REF/'sources'/name;assert sha(source)==r['image_sha256']
        if name not in flows:flows[name]=Flow(pe(source.read_bytes()))
        flow=flows[name];end=r['window_rva']+len(bytes.fromhex(r['old']));cone=flow.cone(end)
        death={f:flags_dead(cone,end,[f]) for f in ['CF','PF','AF','ZF','SF','OF']};live=[f for f,x in death.items()if not x['safe']]
        generated=engine.search(bytes.fromhex(r['old']),seconds=4,max_candidates=192,max_extra_bytes=4)
        oldset={a['new']for a in r['alternatives']};candidates={bytes.fromhex(a['new'])for a in generated['alternatives']}
        # Recode BOTH existing and newly synthesized seeds with real operand
        # encodings. No NOP padding or transfer of another OS's certificates.
        for a in sorted(r['alternatives'],key=lambda a:len(a['new']))[:2]:candidates.add(bytes.fromhex(a['new']))
        exact=[]
        for c in sorted(candidates,key=lambda b:(len(b),b))[:4]:
            forms,truncated=prior.exact.exact(c,len(bytes.fromhex(r['old'])),beam=8)
            exact+=forms[:4]
        candidates.update(exact);accepted=[];rejected=[]
        for c in sorted(candidates,key=lambda b:(len(b),b))[:12]:
            if c.hex()==r['old']:continue
            proof=engine.prove(bytes.fromhex(r['old']),c,live_flags=live)
            if proof.get('proved'):accepted.append(dict(new=c.hex(),bytes_saved=len(bytes.fromhex(r['old']))-len(c),proof=proof,
                known_v45=c.hex()in oldset,exact_length=len(c)*2==len(r['old']),production_eligible=False))
            else:rejected.append(dict(new=c.hex(),result=proof))
        results.append(dict(module=name,image_sha256=r['image_sha256'],window_rva=r['window_rva'],old=r['old'],
            flags_live_at_boundary=live,individual_flag_death=death,search=generated,alternatives=accepted,rejections=rejected,
            whole_function_and_exception_contract_closed=False))
        print('v47 bounded search',name,hex(r['window_rva']),len(accepted),'endpoint alternatives',flush=True)
    emit('expanded-multiply-search.json',dict(rows=results,models={str(Path(m.__file__).resolve()):sha(m.__file__)for m in [engine,engine.s,engine.s.m,prior.exact]},
        methods=['LEA/SIB','addition/subtraction/shift chains','constant decomposition','copy/constant propagation','intermediate affine slices','permuted register orders','individual flag liveness','exact real encodings'],
        search_exhaustive=False,certificates_from_other_systems_imported=False,production_integrations=0,bytes_certified_assigned_reused=0))

if __name__=='__main__':main()
