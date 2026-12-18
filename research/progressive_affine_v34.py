"""NT4 adapter for frozen Server 2003 modular/cursor/family admission methods.

Search proposals are not proof or cost certificates. NT4's full-state model is
the only acceptance authority. Memory and atomic backends remain disabled.
"""
from ssa_superopt_v34 import *
import ast,math,types
METHODS=DEST/'server-methods'
sys.path.insert(0,str(METHODS))
from progressive_search import Search
from search_profiles import Profile
from adaptive_budget import Admission
import hybrid_synthesis_v33 as native

# Reuse the exact modular inverse algorithm, without importing the Server
# assembler/model or inheriting any of its binary addresses or measurements.
tree=ast.parse((METHODS/'hybrid_synthesis-reference.py').read_text())
selected=ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in ['signed','inverse_coefficients']],type_ignores=[])
namespace=dict(functools=functools,math=math)
exec(compile(selected,str(METHODS/'hybrid_synthesis-reference.py'),'exec'),namespace)
HYBRID=types.SimpleNamespace(signed=namespace['signed'],inverse_coefficients=namespace['inverse_coefficients'],_encode=native._encode,__file__=__file__)

def refine(old,ceiling,cache):
    """Persistent expansion nodes/cursors survive 8->16->32 budget increases."""
    profiles={8:Profile(2,128,12,9,2,2,8,1500),16:Profile(3,384,24,18,3,2,12,1500),32:Profile(4,1024,48,30,4,3,16,1500)}
    profile=profiles[ceiling];rows={};metrics=[]
    for i in instructions(old):
        o=i.operands
        if i.mnemonic!='imul' or len(o)!=3 or o[0].type!=1 or o[1].type!=1 or o[2].type!=2 or o[0].size!=4:continue
        source,dest=i.reg_name(o[1].reg),i.reg_name(o[0].reg)
        if dest in ['esp','ebp']:continue
        search=Search(SSA/'search-cursors',o[2].imm,source,dest,HYBRID)
        m=search.advance(profile,time.monotonic()+1.5,1024);metrics.append(dict(offset=i.address,**m))
        for p in search.proposals():
            code=old[:i.address]+p['raw']+old[i.address+i.size:]
            if code==old:continue
            rows.setdefault(code.hex(),dict(new=code.hex(),mode=32,bytes=len(code),family=p['family'],estimated_costs={'heuristic386':reference.estimate(code)},decomposition=p['decomposition']))
        search.close()
    admission=Admission(list(rows.values()),profile);accepted=[];rejected=[];deadline=time.monotonic()+10
    while time.monotonic()<deadline:
        row=admission.next()
        if row is None:break
        p=cache.prove(old,bytes.fromhex(row['new']));good=p['proved']
        admission.feedback(row,p['status'],improved=good and row['bytes']<len(old))
        row=dict(row,groups=sorted(row.get('groups',[])))
        item=dict(**row,bytes_saved=len(old)-row['bytes'],proof=p,generator='Server modular inverse + durable cursor; NT4 whole-window proof',installed=False)
        (accepted if good else rejected).append(item)
    return dict(alternatives=accepted,rejected=rejected,search=metrics,admission=admission.report({}),profile=ceiling,complete=False)

if __name__=='__main__':
    # A truncated expansion must resume its exact node cursor after reopening.
    import tempfile
    with tempfile.TemporaryDirectory(dir=SSA) as tmp:
        a=Search(tmp,40,'edi','eax',HYBRID);low=Profile(2,1,4,6,2,1,4,1500);r1=a.advance(low,time.monotonic()+10,1024);a.close()
        b=Search(tmp,40,'edi','eax',HYBRID);r2=b.advance(Profile(3,96,12,12,3,2,8,1500),time.monotonic()+10,1024);assert r2['states_already_expanded']>0 and r2['states']>r1['states'];assert b.proposals();b.close()
    for w in [8,16]:
        for a in [-1,2,3,4,5,8,9,16]:
            for k in [0,1,7,40,127,-128]:
                values=HYBRID.inverse_coefficients(k,a,1,w)
                assert all((a*q+1-k)%(1<<w)==0 for q in values)
    files=[dict(path=str(p.relative_to(ROOT)),sha256=core.sha(p.read_bytes())) for p in METHODS.glob('*.py')]
    (SSA/'server-method-tests.json').write_text(json.dumps(dict(passed=True,exact_partial_cursor_resumed=[r1,r2],frozen_methods=files,NT4_model_authoritative=True,Server_costs_or_offsets_imported=False),indent=2)+'\n')
    print('Server search cursor/modular adapter PASS',flush=True)
