"""Bounded inverse affine search. Proposals always require full-window proof.

No native multiply, pure arithmetic or signed-imm8 family is assumed cheapest.
Temporary registers are usable only when the unchanged suffix kills them first.
"""
import functools,collections,time
from lea_mov_v28 import assemble
def asm(text):return assemble(text,32)

LIMITS=dict(depth=4,states=16000,beam=256,paths_per_value=3,per_family=12)

def family(raw,md):
    ins=list(md.disasm(raw,0))
    mul=sum(i.mnemonic=='imul' for i in ins)
    return 'native' if mul and len(ins)==1 else 'hybrid' if mul else 'arithmetic'

def _encode(seed,source,dest,path):
    # path is in execution order and names the input-coefficient map a*q+b.
    if seed==1:prefix=[] if source==dest else [f'mov {dest},{source}']
    elif seed==0:prefix=[f'mov {dest},0']
    else:prefix=[f'imul {dest},{source},{seed}']
    text=prefix+[p[2] for p in path]
    results=[]
    if text:
        try:results.append(asm(';'.join(text)))
        except Exception:pass
    if seed==1 and source!=dest and path and source!='esp':
        k=path[0][0]+path[0][1]
        if k not in [2,3,5,9]:return results
        folded=[f'lea {dest},[{source}+{source}*{k-1}]']+[p[2] for p in path[1:]]
        try:results.append(asm(';'.join(folded)))
        except Exception:pass
    return results

@functools.lru_cache(maxsize=1024)
def chains(coefficient,source,dest,mode=32,depth=4):
    if mode!=32:return ()
    k=((coefficient+0x80000000)&0xffffffff)-0x80000000
    operations=[(-1,0,f'neg {dest}','neg')]
    operations += [(1<<n,0,f'shl {dest},{n}','shift') for n in [1,2,3,4,8]]
    if dest!='esp':operations += [(n,0,f'lea {dest},[{dest}+{dest}*{n-1}]','mul-lea') for n in [3,5,9]]
    if source!=dest:
        operations += [(1,1,f'add {dest},{source}','add'),(1,-1,f'sub {dest},{source}','sub')]
        if dest!='esp':operations += [(n,1,f'lea {dest},[{source}+{dest}*{n}]','affine') for n in [2,4,8]]
        if source!='esp':operations += [(1,n,f'lea {dest},[{dest}+{source}*{n}]','affine') for n in [2,4,8]]
    found={};beam=[(k,())];expanded=0
    for level in range(min(depth,LIMITS['depth'])+1):
        pool=collections.defaultdict(list)
        for value,path in beam:
            # Retain full-width native residuals too; signed-imm8 seeds are preferred
            # only for search order, never as performance evidence.
            if -0x80000000<=value<=0x7fffffff:
                for raw in _encode(value,source,dest,path):found.setdefault(raw,dict(seed=value,post_steps=len(path),signed_imm8=-128<=value<=127))
            if level==depth:continue
            for a,b,text,kind in operations:
                if (value-b)%a:continue
                prior=(value-b)//a
                if abs(prior)>max(abs(k)*2+16,1024):continue
                new=((a,b,text,kind),)+path;expanded+=1
                choices=pool[prior]
                if new not in choices:choices.append(new)
                choices.sort(key=lambda p:(sum(len(x[2]) for x in p),str(p)));del choices[LIMITS['paths_per_value']:]
                if expanded>=LIMITS['states']:break
            if expanded>=LIMITS['states']:break
        # Diverse small seeds and exact divisions, with a stable finite budget.
        beam=[(v,p) for v,ps in pool.items() for p in ps]
        beam.sort(key=lambda x:(0 if x[0]==1 else 1 if -128<=x[0]<=127 else 2,abs(x[0]),sum(len(p[2]) for p in x[1]),str(x[1])))
        beam=beam[:LIMITS['beam']]
        if expanded>=LIMITS['states']:break
    # Separate family buckets prevent a compact native IMUL pruning all arithmetic.
    buckets=collections.defaultdict(list)
    for raw,meta in found.items():
        native=meta['post_steps']==0 and meta['seed'] not in [0,1]
        fam='native' if native else 'hybrid' if meta['seed'] not in [0,1] else 'arithmetic'
        buckets[fam].append(dict(raw=raw,**meta,family=fam,states=expanded))
    out=[]
    for fam,rows in sorted(buckets.items()):
        rows.sort(key=lambda r:(len(r['raw']),not r['signed_imm8'],r['post_steps'],r['raw']))
        selected=rows[:LIMITS['per_family']]
        # Keep pure three-LEA solutions with their initial MOV folded.
        if fam=='arithmetic':
            selected+=sorted(rows,key=lambda r:(r['post_steps'],len(r['raw']),r['raw']))[:4]
        out.extend({r['raw']:r for r in selected}.values())
    return tuple(out)

def killed_temporaries(ins,right,regs,aliases):
    result=[]
    for reg in regs:
        if reg in ['esp','ebp']:continue
        for i in ins:
            if i.address<right:continue
            reads,writes=i.regs_access()
            if reg in {aliases.get(i.reg_name(r),(None,))[0] for r in reads}:break
            # Only a full 32-bit write kills an arbitrary previous value.
            if reg in {i.reg_name(r) for r in writes}:result.append(reg);break
    return result

def fold_offset(raw,offset,md,dest):
    ins=list(md.disasm(raw,0))
    if not ins:return []
    i=ins[-1];out=[]
    # Folding is a proposal: flags from ADD/SUB may remain live and reject it.
    if i.mnemonic=='lea' and i.reg_name(i.operands[0].reg)==dest:
        m=i.operands[1].mem
        parts=[]
        if m.base:parts.append(i.reg_name(m.base))
        if m.index:parts.append(i.reg_name(m.index)+'*'+str(m.scale))
        disp=m.disp+offset
        expr='+'.join(parts)+(f'{disp:+d}' if parts else str(disp))
        try:out.append(raw[:i.address]+asm(f'lea {dest},[{expr}]'))
        except Exception:pass
    return out

def window_proposals(raw,mode,md,regs,aliases,deadline):
    if mode!=32:return {}
    ins=list(md.disasm(raw,0));out={}
    for index,i in enumerate(ins):
        if time.monotonic()>deadline:break
        o=i.operands
        if i.mnemonic!='imul' or len(o)!=3 or o[0].type!=1 or o[1].type!=1 or o[2].type!=2 or o[0].size!=4:continue
        dest,source=i.reg_name(o[0].reg),i.reg_name(o[1].reg)
        if dest in ['esp','ebp']:continue
        left=i.address;right=left+i.size
        if index:
            p=ins[index-1]
            if p.mnemonic=='mov' and p.operands[0].type==p.operands[1].type==1 and p.operands[0].size==4 and p.reg_name(p.operands[0].reg)==dest==source:
                left=p.address;source=p.reg_name(p.operands[1].reg)
        seedsets=[(source,b'',False)]
        if source==dest:
            for temp in killed_temporaries(ins,right,regs,aliases):
                if temp!=dest:seedsets.append((temp,asm(f'mov {temp},{source}'),True))
        for base,prelude,temporary in seedsets:
            for c in chains(o[2].imm,base,dest):
                chain=prelude+c['raw'];name=('temporary-' if temporary else '')+c['family']
                new=raw[:left]+chain+raw[right:]
                out.setdefault(new,'hybrid-v25:'+name)
                if index+1<len(ins):
                    j=ins[index+1];jo=j.operands
                    if j.mnemonic in ['add','sub'] and len(jo)==2 and jo[0].type==1 and j.reg_name(jo[0].reg)==dest and jo[1].type==2:
                        offset=jo[1].imm*(1 if j.mnemonic=='add' else -1)
                        for folded in fold_offset(chain,offset,md,dest):
                            out.setdefault(raw[:left]+folded+raw[j.address+j.size:],'hybrid-v25:fused-'+name)
    return out

def measured_pareto(options,cpu,measurements):
    """Conservative interval dominance, bytes and calibrated whole-window cost.

    measurements[new_hex][cpu] = {cost_low, cost_high, source}.
    Unmeasured options remain unresolved; heuristics never become evidence.
    """
    eligible=[o for o in options if o.get('accepted')]
    measured=[];unmeasured=[]
    for o in eligible:
        m=measurements.get(o['new'],{}).get(cpu)
        if m is None:unmeasured.append(o);continue
        if m['source']!='calibrated-PIT-whole-window':raise ValueError('Measured Pareto requires calibrated complete-window PIT evidence')
        if m['cost_low']>m['cost_high']:raise ValueError('invalid interval')
        measured.append(dict(o,measured=m))
    frontier=[];dominated=[]
    for a in measured:
        n=len(bytes.fromhex(a['new']))
        better=[b for b in measured if b['new']!=a['new'] and len(bytes.fromhex(b['new']))<=n and b['measured']['cost_high']<=a['measured']['cost_low'] and (len(bytes.fromhex(b['new']))<n or b['measured']['cost_high']<a['measured']['cost_low'])]
        (dominated if better else frontier).append(a)
    return dict(cpu=cpu,frontier=frontier,dominated=dominated,unmeasured=unmeasured,metric='bytes and conservative interval of calibrated complete-window cycle cost',optimum_claim=False)
