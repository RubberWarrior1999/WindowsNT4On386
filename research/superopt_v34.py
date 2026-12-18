"""Bounded affine synthesis of complete multi-output register windows.

Endpoint expressions are inferred and SMT-verified, not accepted by samples.
Residual goal decomposition discovers fusions with source sums and saved copies.
"""
from superopt_v33 import *
from lea_sequences_v29 import affine
from safety_superopt_v33 import loader_obligation
import itertools
DEST=ROOT/'superopt-v34';MASK=0xffffffff
assemble=functools.lru_cache(maxsize=30000)(assemble)
LIMIT34=dict(goals_depth=3,forms_per_goal=10,goal_states=64,goal_seconds=0.6,plans=80,queries=80,solver_ms=1500,suffixes=3,max_changed_registers=3)

def vector(expr):
    result=affine(expr,32)
    if result is None:return None
    coeff,constant=result
    return tuple(coeff.get(r,0) for r in GPRS)+(constant,)
def addv(a,b):return tuple((x+y)&MASK for x,y in zip(a,b))
def subv(a,b):return tuple((x-y)&MASK for x,y in zip(a,b))
def mulv(a,k):return tuple(x*k&MASK for x in a)
def signed(x):return x-0x100000000 if x&0x80000000 else x
INITIAL={r:tuple(int(i==j) for i in range(len(GPRS)))+(0,) for j,r in enumerate(GPRS)}

def direct(dest,goal,current):return direct_cached(dest,goal,tuple(current.items()))
@functools.lru_cache(maxsize=20000)
def direct_cached(dest,goal,items):
    current=dict(items)
    out=set()
    if current[dest]==goal:out.add(b'')
    for reg,value in current.items():
        if value==goal:out.add(assemble(f'mov {dest},{reg}',32))
    for base in [None]+list(GPRS):
        for index in [None]+[r for r in GPRS if r!='esp']:
            if not base and not index:continue
            for scale in ([1] if not index else [1,2,4,8]):
                value=addv(current[base] if base else (0,)*9,mulv(current[index],scale) if index else (0,)*9)
                if value[:-1]!=goal[:-1]:continue
                disp=signed((goal[-1]-value[-1])&MASK);parts=([base] if base else [])+([index+'*'+str(scale)] if index else [])
                expression='+'.join(parts)+(f'{disp:+d}' if disp else '')
                try:out.add(assemble(f'lea {dest},[{expression}]',32))
                except Exception:pass
    return tuple(out)

def forms(dest,goal,current,depth=3):
    """Inverse affine grammar, with no scratch or source-alias assumptions."""
    stable={r:v for r,v in current.items() if r!=dest};memo={};expanded=0;deadline=time.monotonic()+LIMIT34['goal_seconds']
    def search(target,left):
        nonlocal expanded
        key=(target,left)
        if key in memo:return memo[key]
        out=set(direct(dest,target,current))
        # Native products remain candidates on both size and cycle axes.
        for reg,v in current.items():
            nonzero=next((j for j,x in enumerate(v[:-1]) if x==1),None)
            if nonzero is None:continue
            k=target[nonzero]
            if mulv(v,k)==target:
                try:out.add(assemble(f'imul {dest},{reg},{signed(k)}',32))
                except Exception:pass
        expanded+=1
        if left and expanded<LIMIT34['goal_states'] and time.monotonic()<deadline:
            residuals=[]
            for factor in [2,3,4,5,8,9,16,32,64,128,256,512]:
                # Exact signed quotients are a bounded search subset of modular
                # division. Every inferred expression is independently proved.
                if all(signed(x)%factor==0 for x in target):
                    previous=tuple((signed(x)//factor)&MASK for x in target)
                    tail=f'shl {dest},{factor.bit_length()-1}' if factor&(factor-1)==0 else f'lea {dest},[{dest}+{dest}*{factor-1}]'
                    residuals.append((previous,tail))
            for reg,value in stable.items():
                for scale in [1,2,4,8]:
                    remaining=subv(target,value)
                    if all(signed(x)%scale==0 for x in remaining):
                        previous=tuple((signed(x)//scale)&MASK for x in remaining)
                        if dest!='esp':residuals.append((previous,f'lea {dest},[{reg}+{dest}*{scale}]'))
                    if reg!='esp':residuals.append((subv(target,mulv(value,scale)),f'lea {dest},[{dest}+{reg}*{scale}]'))
            # Rank intermediate expressions, not the original product alone.
            residuals.sort(key=lambda x:(sum(v!=0 for v in x[0][:-1]),sum(abs(signed(v)).bit_length() for v in x[0]),x[1]))
            for previous,tail in residuals[:20]:
                if expanded>=LIMIT34['goal_states'] or time.monotonic()>deadline:break
                if previous==target:continue
                if left>1 and not direct(dest,previous,current):
                    # Remaining depth is spent on a small diverse subset.
                    if sum(v!=0 for v in previous[:-1])>1:continue
                for prefix in search(previous,left-1):
                    try:out.add(prefix+assemble(tail,32))
                    except Exception:pass
        ranked=sorted(out,key=lambda b:(len(b),reference.estimate(b) if b else 0,b))
        compact=ranked[:5];fast=sorted(out,key=lambda b:(reference.estimate(b) if b else 0,len(b),b))[:5]
        memo[key]=tuple(dict.fromkeys(compact+fast))[:LIMIT34['forms_per_goal']];return memo[key]
    return search(goal,depth)

def prove34(old,new,export=False):
    try:
        a,b=pure(old),pure(new)
        if a['undefined']!=b['undefined']:return dict(proved=False,status='flag-contract',old_undefined=sorted(a['undefined']),new_undefined=sorted(b['undefined']))
        q,lemma=loader_obligation(old,new,{},{});q.set(timeout=LIMIT34['solver_ms']);status=q.check()
    except (ValueError,z.Z3Exception) as e:return dict(proved=False,status='unsupported',reason=str(e))
    result=dict(proved=status==z.unsat,status=str(status),all_256_GPR_bits=True,defined_flags=sorted(set(FLAGS)-a['undefined']),undefined_flags=sorted(a['undefined']),
        preconditions='true',memory_accesses=0,Performance_final_state=True,internal_debug_boundaries_may_change=True)
    if status==z.sat:
        model=q.model();result.update(counterexample={r:model.eval(z.BitVec(r,32),model_completion=True).as_long() for r in GPRS},input_flags={f:z.is_true(model.eval(z.Bool(f),model_completion=True)) for f in FLAGS})
    if export and status==z.unsat:
        folder=DEST/'proofs';folder.mkdir(parents=True,exist_ok=True);query=q.to_smt2();key=core.sha(query.encode());file=folder/(key+'.smt2')
        if file.exists():assert file.read_text()==query
        else:file.write_text(query)
        result['SMT_file']=str(file.relative_to(DEST));result['SMT_sha256']=core.sha(file.read_bytes())
        if lemma and lemma['status']=='unsat' and lemma.get('final_query_kind'):
            result['composition']={k:v for k,v in lemma.items() if k!='query'};lemma_query=lemma['query'].to_smt2();lf=folder/(core.sha(lemma_query.encode())+'-lemma.smt2')
            if lf.exists():assert lf.read_text()==lemma_query
            else:lf.write_text(lemma_query)
            result['lemma_file']=str(lf.relative_to(DEST));result['lemma_sha256']=core.sha(lf.read_bytes());assert lemma['status']=='unsat'
        elif lemma:result['unused_prefix_candidate_lemma_status']=lemma['status']
    return result

def synthesize34(old,incumbents=()):
    state=pure(old);ins=instructions(old);proposed={code:'retained/native whole-window alternative' for code in incumbents};summaries=[]
    for tailn in range(1,min(LIMIT34['suffixes'],len(ins)-1)+1):
        tail=b''.join(bytes(i.bytes) for i in ins[-tailn:]);body=old[:-len(tail)];m=pure(body);goals={};valid=True
        for r in GPRS:
            expr=z.simplify(m['regs'][r])
            if z.eq(expr,z.BitVec(r,32)):continue
            v=vector(expr)
            if v is None or r=='esp':valid=False;break
            goals[r]=v
        if not valid or not goals or len(goals)>LIMIT34['max_changed_registers']:continue
        summaries.append(dict(tail_bytes=tail.hex(),goals={r:list(v) for r,v in goals.items()},initial_state_constraints='none'))
        for order in itertools.permutations(goals):
            plans=[(b'',dict(INITIAL))]
            for dest in order:
                nextplans=[]
                for raw,current in plans:
                    for code in forms(dest,goals[dest],current,LIMIT34['goals_depth']):
                        after=dict(current);after[dest]=goals[dest];nextplans.append((raw+code,after))
                plans=sorted(nextplans,key=lambda x:(len(x[0]),reference.estimate(x[0]) if x[0] else 0))[:12]
            for raw,_ in plans:
                if raw+tail!=old:proposed.setdefault(raw+tail,'Multi-output affine endpoint / inverse residual goal synthesis + unchanged suffix')
    # A saved copy may be scheduled between two arithmetic steps. Legal-looking
    # adjacent reorderings remain proposals and must pass complete-state SMT.
    for raw,why in list(proposed.items()):
        ii=instructions(raw)
        for n in range(len(ii)-1):
            if ii[n].mnemonic!='mov' and ii[n+1].mnemonic!='mov':continue
            code=b''.join(bytes(ii[n+1].bytes) if j==n else bytes(ii[n].bytes) if j==n+1 else bytes(v.bytes) for j,v in enumerate(ii))
            proposed.setdefault(code,why+' / rescheduled register copy')
    approved=[];rejected=[];ordered=sorted(proposed,key=lambda b:(len(b),reference.estimate(b),b))[:LIMIT34['queries']]
    for code in ordered:
        if code==old:continue
        p=prove34(old,code,export=True);a=dict(new=code.hex(),asm=[i.mnemonic+' '+i.op_str for i in instructions(code)],bytes=len(code),bytes_saved=len(old)-len(code),proof=p,generator=proposed[code],installed=False)
        (approved if p['proved'] else rejected).append(a)
    return dict(old=old.hex(),asm=[i.mnemonic+' '+i.op_str for i in ins],alternatives=approved,rejected=rejected,affine_summaries=summaries,limits=LIMIT34,search_complete=False,OS_integration=False)
