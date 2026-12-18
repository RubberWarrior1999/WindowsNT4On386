"""W2K v57 portable multi-output/XCHG/exact-byte proposals, proved by NT4."""
from ssa_superopt_v34 import *
from cache_cas_v35 import OUT,METHODS,Lemmas35,atomic_json
sys.path.insert(0,str(METHODS))
import portable_div_xchg_v57 as portable
import portable_permutations_v57 as permutations

def convert(v):return tuple(v[GPRS.index(r)] for r in portable.GPRS)+(v[-1],)

def exact_encodings(raw,wanted):
    """Direct exact-length search over equivalent encodings; never insert NOP."""
    ii=instructions(raw);choices=[]
    for i in ii:
        opts={bytes(i.bytes)};o=i.operands
        if i.mnemonic=='lea' and i.addr_size==4 and o[0].size==4 and o[1].type==3:
            m=o[1].mem;dest=i.reg_name(o[0].reg);base=i.reg_name(m.base) if m.base else None;index=i.reg_name(m.index) if m.index else None
            for force in [None,'sib','disp8','disp32']:
                try:opts.add(portable.lea_encoding(dest,base,index,m.scale,m.disp,force))
                except (ValueError,AssertionError,TypeError):pass
        elif i.mnemonic=='xchg' and len(o)==2 and all(x.type==1 and x.size==4 for x in o):opts.update(portable.xchg_encodings(*(i.reg_name(x.reg) for x in o)))
        elif i.mnemonic in ['inc','dec'] and len(o)==1 and o[0].type==1 and o[0].size==4:
            n=portable.GPRS.index(i.reg_name(o[0].reg));opts.add(bytes([0xff,(0xc0 if i.mnemonic=='inc' else 0xc8)+n]))
        choices.append(sorted(opts,key=lambda b:(len(b),b)))
    out=[]
    def visit(n,body):
        if len(out)>=32 or len(body)>wanted:return
        if n==len(choices):
            if len(body)==wanted:out.append(body)
            return
        for op in choices[n]:visit(n+1,body+op)
    visit(0,b'');return out

def stage(old,previous,level,cache):
    start=time.monotonic();ii=instructions(old);rows={bytes.fromhex(a['new']):dict(a,generator=a.get('generator','retained v34')) for a in previous};rows.setdefault(old,dict(new=old.hex(),bytes=len(old),bytes_saved=0,generator='original reference'))
    # Native compact paths must survive family admission even if a later
    # flag-producing suffix hides the MOV+IMUL fold from affine inversion.
    for n,i in enumerate(ii[:-1]):
        j=ii[n+1];a,b=i.operands,j.operands
        if i.mnemonic=='mov' and j.mnemonic=='imul' and len(a)==2 and len(b)==3 and all(o.type==1 and o.size==4 for o in a) and b[0].type==b[1].type==1 and b[2].type==2 and i.reg_name(a[0].reg)==j.reg_name(b[0].reg)==j.reg_name(b[1].reg):
            code=old[:i.address]+assemble(f'imul {i.reg_name(a[0].reg)},{i.reg_name(a[1].reg)},{b[2].imm}',32)+old[j.address+j.size:];rows.setdefault(code,dict(generator='native MOV+IMUL propagation'))
    metrics=[];limits={0:dict(nodes=1800,beam=8,depth=3),1:dict(nodes=6000,beam=16,depth=4),2:dict(nodes=14000,beam=24,depth=5)}[level]
    for tailn in range(1,min(3,len(ii))):
        tail=b''.join(bytes(i.bytes) for i in ii[-tailn:]);body=old[:-len(tail)];state=pure(body);goals={}
        for r in GPRS:
            expr=z.simplify(state['regs'][r])
            if z.eq(expr,z.BitVec(r,32)):continue
            v=vector(expr)
            if v is None or r=='esp':goals={};break
            goals[r]=convert(v)
        if not goals or len(goals)>3:continue
        # Complete permutations, including a temporary killed by the preserved
        # suffix, get a separate cycle-based XCHG/MOV family reservation.
        for temporary in [None,*goals]:
            mapping={};valid=True
            for r in GPRS:
                if r==temporary:continue
                expr=z.simplify(state['regs'][r]);source=next((s for s in GPRS if z.eq(expr,z.BitVec(s,32))),None)
                if source is None:valid=False;break
                if source!=r:mapping[r]=source
            if valid and mapping and set(mapping)==set(mapping.values()) and temporary not in mapping:
                for a in permutations.generate(mapping,dead_temporary=temporary,max_variants=24)['candidates']:
                    rows.setdefault(bytes.fromhex(a['hex'])+tail,dict(generator='W2K v57 cycle permutation '+a['kind']))
        sources=list(dict.fromkeys(list(goals)+[r for v in goals.values() for j,r in enumerate(portable.GPRS) if v[j]]))
        constants={signed(x) for v in goals.values() for x in v[:-1] if x not in [0,1]}
        for size in sorted({len(body),max(1,len(body)-1),max(1,len(body)-2)}):
            result=portable.synthesize(goals,size,mutable=list(goals),sources=sources,multipliers=sorted(constants)[:3],max_depth=limits['depth'],max_nodes=limits['nodes'],beam=limits['beam'])
            metrics.append(dict(tail=tail.hex(),body_bytes=size,expanded=result['expanded'],exhausted=result['budget_exhausted']))
            for a in result['candidates']:rows.setdefault(bytes.fromhex(a['hex'])+tail,dict(generator='W2K v57 exact-byte correlated-output grammar incl. XCHG'))
        if time.monotonic()-start>8+level*6:break
    # Exact encodings are searched after compact/fast synthesis, not produced
    # by executing arbitrary padding or prefix bytes.
    for code in sorted(rows,key=lambda b:(len(b),b))[:60]:
        if len(code)<len(old):
            for exact in exact_encodings(code,len(old)):rows.setdefault(exact,dict(generator='exact ModR/M/SIB/disp encoding of retained alternative'))
    accepted=[];rejected=[]
    order=sorted(rows,key=lambda b:(0 if len(b)==len(old) else 1,len(b),reference.estimate(b),b))[:100]
    for code in order:
        p=cache.prove(old,code);row=dict(new=code.hex(),bytes=len(code),bytes_saved=len(old)-len(code),proof=p,generator=rows[code]['generator'],estimated_cost=reference.estimate(code),estimated_not_measured=True,installed=False)
        (accepted if p['proved'] else rejected).append(row)
    frontier=[a for a in accepted if not any(b['bytes']<=a['bytes'] and b['estimated_cost']<=a['estimated_cost'] and (b['bytes']<a['bytes'] or b['estimated_cost']<a['estimated_cost']) for b in accepted)]
    return dict(alternatives=accepted,rejected=rejected,estimated_frontier=frontier,metrics=metrics,budget=limits,seconds=time.monotonic()-start,exact_size_alternatives=sum(a['bytes']==len(old) and a['new']!=old.hex() for a in accepted),search_complete=False)

def main():
    import os
    tag=os.environ.get('NT4_EXACT35_TAG','');assert all(c.isalnum() or c in '-_' for c in tag)
    old_rows=json.loads((SSA/'hot-candidates.json').read_text());cache=Lemmas35();path=OUT/('ssa-exact-14'+tag+'.json');done=json.loads(path.read_text()) if path.exists() else []
    keys={(r['module'],r['rva']) for r in done}
    for r in old_rows:
        if (r['module'],r['rva']) in keys:continue
        print('Exact SSA',r['module'],hex(r['rva']),r['frequency'],flush=True);stages=[];prior=[]
        if r['stages']:
            old=bytes.fromhex(r['stages'][0]['old'])
            for s in r['stages']:
                if s['old']==old.hex():prior+=(s['SSA'] or {}).get('alternatives',[])+s['modular_continuation']['alternatives']
            # Existing static native/fast alternatives with exactly the same
            # decoded original are reference seeds, never inferred preconditions.
            for catalog in json.loads((DEST/'candidates.json').read_text()):
                if catalog['old']==old.hex() and catalog['module']==r['module']:prior+=catalog['alternatives']
            before=set();last_yield=None
            for level in range(3):
                result=stage(old,prior,level,cache);new_front={a['new'] for a in result['estimated_frontier']};improvements=len(new_front-before-{old.hex()});yield_rate=improvements/max(result['seconds'],.001)
                result.update(profile=['expanded','intensive','deep'][level],new_estimated_frontier_points=improvements,marginal_points_per_host_second=yield_rate,not_CPU_performance_measurement=True)
                stages.append(result);prior=result['alternatives'];before|=new_front
                # Exploration of a requested exact-size family is reserved in
                # expanded; further effort depends on observed local yield.
                advance=bool(r['frequency'] and improvements and (last_yield is None or yield_rate>=last_yield*.05))
                result['advance_due_to_measured_search_yield']=advance;last_yield=yield_rate
                if not advance:break
            row=dict(module=r['module'],rva=r['rva'],old=old.hex(),source_sha256=r['source_sha256'],frequency=r['frequency'],stages=stages,certified_free_bytes=0,production_installed=False)
        else:row=dict(module=r['module'],rva=r['rva'],frequency=r['frequency'],stages=[],held_reason=r['held_reason'])
        done.append(row);atomic_json(path,done)
    print('Exact/compact/fast SSA pass complete',len(done),'sites',flush=True)
if __name__=='__main__':main()
