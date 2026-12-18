"""Multi-output SSA, shared partial products and persistent compositional lemmas."""
from superopt_v34 import *
import sqlite3,hashlib
SSA=DEST/'ssa';SSA.mkdir(exist_ok=True)
MODEL=core.sha(b''.join((ROOT/n).read_bytes() for n in ['superopt_model_v32.py','superopt_v34.py','safety_superopt_v33.py']))
SCHEMA='Performance-pure-registers-all-GPR-defined-flags-v34-SSA-1'

class Lemmas:
    def __init__(self):
        self.db=sqlite3.connect(SSA/'lemmas.sqlite');self.db.execute('CREATE TABLE IF NOT EXISTS lemmas (key TEXT PRIMARY KEY, kind TEXT NOT NULL, data TEXT NOT NULL)');self.hits=0;self.misses=0
    def key(self,kind,payload):return core.sha(json.dumps(dict(schema=SCHEMA,model=MODEL,z3=z.get_version_string(),mode=32,kind=kind,payload=payload),sort_keys=True).encode())
    def get(self,key):
        row=self.db.execute('SELECT data FROM lemmas WHERE key=?',(key,)).fetchone()
        if not row:self.misses+=1;return None
        data=json.loads(row[0]);p=data.get('proof',{})
        for a,b in [('SMT_file','SMT_sha256'),('lemma_file','lemma_sha256')]:
            if a in p and (not (DEST/p[a]).exists() or core.sha((DEST/p[a]).read_bytes())!=p[b]):self.misses+=1;return None
        self.hits+=1;return data
    def put(self,key,kind,data):
        self.db.execute('INSERT OR REPLACE INTO lemmas VALUES (?,?,?)',(key,kind,json.dumps(data,sort_keys=True)));self.db.commit()
    def prove(self,old,new):
        key=self.key('whole-window',dict(old=old.hex(),new=new.hex(),assumptions='true'));cached=self.get(key)
        if cached:return dict(cached['proof'],persistent_lemma_cache_hit=True,cache_key=key)
        p=prove34(old,new,export=True)
        if p['proved']:self.put(key,'whole-window',dict(proof=p,old=old.hex(),new=new.hex(),assumptions='true'))
        return dict(p,persistent_lemma_cache_hit=False,cache_key=key)
    def equal(self,left,right):
        key=self.key('expression',dict(left=z.simplify(left).sexpr(),right=z.simplify(right).sexpr(),assumptions='true'));cached=self.get(key)
        if cached:return True
        q=z.Solver();q.set(timeout=400);q.add(left!=right)
        if q.check()!=z.unsat:return False
        folder=DEST/'proofs';folder.mkdir(exist_ok=True);p=folder/('expr-'+key+'.smt2');p.write_text(q.to_smt2())
        proof=dict(proved=True,status='unsat',SMT_file=str(p.relative_to(DEST)),SMT_sha256=core.sha(p.read_bytes()))
        self.put(key,'expression',dict(proof=proof));return True

def trace(raw):
    state=pure(raw);version={r:0 for r in GPRS};nodes=[];previous={r:z.BitVec(r,32) for r in GPRS};available={}
    for i,(_,regs,flags,undefined) in zip(instructions(raw),state['states']):
        reads,writes=i.regs_access();read_names={FAMILIES[i.reg_name(r)][0] for r in reads if i.reg_name(r) in FAMILIES}
        # A partial destination preserves the unmodified bits of the previous
        # full register even when Capstone does not list that implicit read.
        read_names.update(FAMILIES[i.reg_name(r)][0] for r in writes if i.reg_name(r) in FAMILIES and not i.reg_name(r).startswith('e'))
        parents={r:f'{r}@{version[r]}' for r in read_names};assignments=[]
        for r in sorted({FAMILIES[i.reg_name(r)][0] for r in writes if i.reg_name(r) in FAMILIES}):
            version[r]+=1;expression=z.simplify(regs[r]);key=expression.sexpr();node=f'{r}@{version[r]}';assignments.append(dict(name=node,register=r,expression=key,parents=parents,affine=vector(expression),same_expression_as=available.get(key)))
            available.setdefault(key,node)
        nodes.append(dict(offset=i.address,size=i.size,bytes=bytes(i.bytes).hex(),assembly=i.mnemonic+' '+i.op_str,assignments=assignments,
            full_registers={r:z.simplify(regs[r]).sexpr() for r in GPRS},defined_flags=sorted(set(FLAGS)-undefined),undefined_flags=sorted(undefined)))
        previous=regs
    return nodes

def synthesize_ssa(old,ceiling=8,cache=None):
    assert ceiling in [8,16,32];ii=instructions(old);assert len(ii)<=ceiling;cache=cache or Lemmas();started=time.monotonic();deadline=started+{8:5,16:8,32:12}[ceiling]
    model=pure(old);nodes=trace(old);candidates={};goal_sets=[]
    for tailn in range(1,min(4,len(ii))):
        tail=b''.join(bytes(i.bytes) for i in ii[-tailn:]);body=old[:-len(tail)];state=pure(body);goals={};valid=True
        for r in GPRS:
            expr=z.simplify(state['regs'][r])
            if z.eq(expr,z.BitVec(r,32)):continue
            v=vector(expr)
            if v is None or r=='esp':valid=False;break
            goals[r]=v
        if not valid or not goals or len(goals)>4:continue
        goal_sets.append(dict(tail=tail.hex(),goals={r:list(v) for r,v in goals.items()}))
        intermediates=set()
        for node in nodes[:-tailn]:
            for a in node['assignments']:
                v=a['affine']
                if v and tuple(v) not in INITIAL.values() and any(v):intermediates.add(tuple(v))
        # Common affine coefficient components are additional goals, not claims
        # that a scratch register or a correlation is available at an entry.
        for a,b in itertools.combinations(goals.values(),2):
            shared=tuple((min(abs(signed(x)),abs(signed(y)))*(1 if signed(x)>=0 else -1))&MASK if signed(x)*signed(y)>0 else 0 for x,y in zip(a,b))
            if any(shared):intermediates.add(shared)
        seeds=[(b'',dict(INITIAL),'no extra partial product')]
        for intermediate in sorted(intermediates,key=lambda v:(sum(x!=0 for x in v),sum(abs(signed(x)).bit_length() for x in v)))[:2]:
            for anchor in list(goals)[:2]:
                if time.monotonic()>deadline:break
                for code in forms(anchor,intermediate,INITIAL,1)[:2]:
                    if not code:continue
                    current=dict(INITIAL);current[anchor]=intermediate;seeds.append((code,current,'shared affine partial product in '+anchor))
        for order in itertools.permutations(goals):
            for prefix,current,why in seeds:
                if time.monotonic()>deadline:break
                plans=[(prefix,current)]
                for dest in order:
                    expanded=[]
                    for raw,values in plans:
                        if time.monotonic()>deadline:break
                        for code in forms(dest,goals[dest],values,2):
                            after=dict(values);after[dest]=goals[dest];expanded.append((raw+code,after))
                    # Preserve a byte/cost trade-off; heuristics do not certify
                    # timing or remove the native reference from the catalog.
                    compact=sorted(expanded,key=lambda x:(len(x[0]),reference.estimate(x[0])))[:4];fast=sorted(expanded,key=lambda x:(reference.estimate(x[0]),len(x[0])))[:4]
                    plans=[];seen=set()
                    for raw,values in compact+fast:
                        if raw not in seen:plans.append((raw,values));seen.add(raw)
                for raw,values in plans:
                    if all(values.get(r)==v for r,v in goals.items()) and raw+tail!=old:candidates.setdefault(raw+tail,why+'; multi-output SSA schedule '+','.join(order))
            if time.monotonic()>deadline:break
        if time.monotonic()>deadline:break
    accepted=[];rejected=[];ordered=sorted(candidates,key=lambda b:(len(b),reference.estimate(b),b))[:{8:48,16:80,32:128}[ceiling]]
    proof_deadline=time.monotonic()+{8:8,16:12,32:20}[ceiling]
    for raw in ordered:
        if time.monotonic()>proof_deadline:break
        p=cache.prove(old,raw);row=dict(new=raw.hex(),bytes=len(raw),bytes_saved=len(old)-len(raw),proof=p,generator=candidates[raw],installed=False)
        (accepted if p['proved'] else rejected).append(row)
    return dict(old=old.hex(),instruction_ceiling=ceiling,actual_instructions=len(ii),SSA=nodes,goal_sets=goal_sets,alternatives=accepted,rejected=rejected,
        persistent_cache_model=MODEL,cache_schema=SCHEMA,cache_hits=cache.hits,cache_misses=cache.misses,generation_budget_exhausted=time.monotonic()>deadline,
        elapsed_seconds=time.monotonic()-started,search_complete=False,preconditions='true',memory_backend_enabled=False)
