"""Finite validation-selection frontier. Measured costs never transfer to production."""
from astra import *
from itertools import product
from collections import defaultdict
import subprocess,zipfile,math
def alternatives():
    b=D/'winpit/am386-dx40';a=read(b/'analysis.json');p=read(b/'plan.json');assert a['verified']
    opts=defaultdict(list)
    for q in read(S/'branch-input.json')['db']:
        site=hex(int(q['site'],16)-0xa0000000+1)
        plans={x['mode']:x for x in p['opts'] if x['site']==site and not x['mismatch']}
        assert len(plans)==4
        for mode in ('direct','eax11','both'):
            r=plans[mode];s=plans['stock'];diff=lambda l,h:sum(x!=y for x,y in zip(bytes.fromhex(l),bytes.fromhex(h),strict=True))
            src=diff(s['src'],r['src']);body=diff(s['body'],r['body'])
            x=[x for x in a['contrasts'] if x['A']=='stock' and x['B']==mode and x['site']==site]
            assert len(x)==4 and all(z['strong']for z in x)
            opts[site].append(dict(key=site+'_'+mode,site=site,variant=mode,entries=q['entries'],floor=min(z['ci'][0] for z in x),median=min(z['saving']for z in x),bytes_changed=src+body,body_saving=5 if body else 0,regions=int(bool(src))+int(bool(body)),pages=(['win:c3'] if src else [])+(['win:128']if body else []),one_less_jump=bool(src),new_resident_bytes=0))
    b=D/'pit/am386-dx40';a=read(b/'analysis.json');pl=read(b/'plan.json');ops={r['name']:r for r in pl['opts']}
    for var in ('NT_gap5','NT_fused_model'):
        x=[q for z in a['cells'] for q in z['comparisons']if q['A']=='NT_active'and q['B']==var]
        assert len(x)==2 and all(z['strong'] for z in x)
        size=sum(sum(i!=j for i,j in zip(bytes.fromhex(ops['NT_active'][k]),bytes.fromhex(ops[var][k]),strict=True))for k in ['source','trampoline'])
        opts['0x356d4'].append(dict(key='nt_'+var,site='0x356d4',variant=var,entries=42414,floor=min(z['ci95'][0]for z in x),median=min(z['delta_A_minus_B']for z in x),bytes_changed=size,body_saving=5 if var=='NT_gap5' else 0,regions=1 if var=='NT_gap5'else 2,pages=['nt:f7'] if var=='NT_gap5'else['nt:35','nt:f7'],one_less_jump=var=='NT_fused_model',new_resident_bytes=0))
    return opts
def score(a,rate=100):
    # Scaling by counts models one fixed all-completing cohort. Per-site lower
    # endpoints are conservative scenario inputs, not a joint confidence bound.
    weight=rate if a['site']=='0x356d4' else 100
    return math.floor(a['floor']*1000)*a['entries']*weight//100
def metrics(combo,rate=100):
    return dict(keys=sorted(r['key']for r in combo),touch=sum(r['bytes_changed'] for r in combo),regions=sum(r['regions']for r in combo),pages=len({p for r in combo for p in r['pages']}),fewer_transfers=sum(r['entries']for r in combo if r['one_less_jump']),potential=sum(r['body_saving'] for r in combo),value=sum(score(r,rate)for r in combo))
def frontier(opts):
    total=[metrics([r for r in c if r])for c in product(*[[None,*v]for v in opts.values()])]
    def vec(x):return [x['touch'],x['regions'],x['pages'],-x['fewer_transfers'],-x['potential'],-x['value']]
    def dominates(a,b):return vec(a)!=vec(b) and all(x<=y for x,y in zip(vec(a),vec(b)))
    return total,[x for x in total if not any(dominates(y,x)for y in total)]
def dp(opts,B,npage,region,rate):
    # Exact module/page mask, with at most one alternative per site.
    tab={(0,0,frozenset()):(0,[])}
    for group in opts.values():
        new=dict(tab)
        for a in group:
            for (n,c,p),(v,t) in tab.items():
                state=(n+a['bytes_changed'],c+a['regions'],p.union(a['pages']))
                if state[0]>B or state[1]>region or len(state[2])>npage:continue
                if v+score(a,rate)>new.get(state,(-1,[]))[0]:new[state]=v+score(a,rate),t+[a['key']]
        tab=new
    return max(tab.values())
def solver():
    t=ROOT.parent/'WfW-3.11-Standard-Mode-analysis-20261209/toolchain/optimization-solver'
    exe=t/'cbc-win64/cbc.exe';wheel=t/'pulp-3.3.0-py3-none-any.whl'
    assert sha(wheel)==next(k['digests']['sha256']for k in read(t/'pulp-3.3.0-pypi.json')['urls']if k['filename']==wheel.name)
    with zipfile.ZipFile(wheel)as z:assert sha(exe)==hashlib.sha256(z.read('pulp/solverdir/cbc/win/i64/cbc.exe')).hexdigest()
    return exe
def cbc(exe,opts,B,npage,region,rate,folder):
    options=[r for g in opts.values() for r in g]
    var={r['key']:'x'+str(i)for i,r in enumerate(options)}
    pg={p:'p'+str(i)for i,p in enumerate(sorted(set(p for r in options for p in r['pages'])))}
    def terms(field):return ' + '.join(str(field(r))+' '+var[r['key']] for r in options)
    text=['Maximize',' obj: '+terms(lambda r:score(r,rate)),'Subject To',' space: '+terms(lambda r:r['bytes_changed'])+' <= '+str(B),' regions: '+terms(lambda r:r['regions'])+' <= '+str(region),' pages: '+' + '.join(pg.values())+' <= '+str(npage)]
    for group in opts.values():text.append(' '+' + '.join(var[r['key']]for r in group)+' <= 1')
    for r in options:
        for p in r['pages']:text.append(' '+var[r['key']]+' - '+pg[p]+' <= 0')
    text+=['Binary',' '+' '.join([*var.values(),*pg.values()]),'End']
    put(folder/'model.lp',('\n'.join(text)+'\n').encode())
    assert not (folder/'solution.txt').exists()
    run=subprocess.run([str(exe),'model.lp','-threads','1','-solve','-solu','solution.txt'],cwd=folder,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,timeout=30)
    put(folder/'run.txt',run.stdout);assert run.returncode==0 and b'ERROR' not in run.stdout
    lines=(folder/'solution.txt').read_text().splitlines();assert lines[0].startswith('Optimal'),lines[0]
    yes={q[1]for q in (line.split()for line in lines[1:])if len(q)>2 and float(q[2])>.5}
    chosen=[r for r in options if var[r['key']]in yes]
    assert len(set(r['site'] for r in chosen))==len(chosen)
    res=metrics(chosen,rate)
    assert res['touch']<=B and res['regions']<=region and res['pages']<=npage
    assert abs(float(lines[0].split()[-1])-res['value'])<.1
    return res

def main():
    guard('cbc dp',130)
    opts=alternatives()
    base={k:[r for r in v if r['variant']!='NT_fused_model']for k,v in opts.items()}
    exe=solver(); runs=[]; front={}
    for name,pool in [('conservative',base),('experimental',opts)]:
        combos,pf=frontier(pool);front[name]=dict(count=len(combos),pareto=pf)
        for B,np,nr,rate in [(2,1,3,100),(4,1,3,100),(24,2,4,100),(50,3,6,100),(128,4,8,100),(24,2,3,25),(24,2,3,200)]:
            guard('solve',15)
            best,selected=dp(pool,B,np,nr,rate)
            res=cbc(exe,pool,B,np,nr,rate,D/'cbc'/str(len(runs)))
            assert best==res['value']
            runs.append(dict(scenario=name,budget=B,pages=np,regions=nr,nt_percent=rate,dp=best,choice=res))
            print(name,B,rate,res['keys'],best/1000)
    emit('optimization.json',dict(time=utcnow(),options=opts,front=front,runs=runs,source=sha(Path(__file__)),solver=sha(exe),units='scenario millimodel cycles per cohort, NOT production. Lower endpoints, all completions, matched profile only. No activation metadata charged. No production eligibility.'))
if __name__=='__main__':main()

