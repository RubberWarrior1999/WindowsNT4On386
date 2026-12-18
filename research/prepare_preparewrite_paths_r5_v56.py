from v56_common import *

def main():
    source=(ROOT/'prove_preparewrite_fast_r4_v56.py').read_text()
    old="""assert len(paths)==1 and not hasattr(paths[0],'external_call_boundary'),[(hex(p.pc),getattr(p,'external_call_boundary',None))for p in paths]
    out=paths[0];expected=dict(s.r);expected.update"""
    new="""assert len(paths)==4 and all(not hasattr(p,'external_call_boundary')for p in paths),[(hex(p.pc),getattr(p,'external_call_boundary',None))for p in paths]
    expected=dict(s.r);expected.update"""
    assert old in source;source=source.replace(old,new)
    start=source.index('    bad=z3.Or(');end=source.index('    record=dict(',start)
    source=source[:start]+"""    proofs=[]
    for index,out in enumerate(paths):
        bad=z3.Or(*[out.r[k]!=expected[k]for k in e.REGS],out.flags!=flags,out.return_pc!=region_load(s.memory,sp,4),*[out.memory.cells[k]!=spec.cells[k]for k in s.memory.cells])
        part=prove('PrepareWrite-r5-fast-normal-path-'+str(index),out.condition,bad,timeout_ms=30000)
        emit('PrepareWrite/fast-normal-r5-path-'+str(index)+'.json',part);assert part['accepted'],part['status'];proofs.append(part)
    q=dict(accepted=all(p['accepted']for p in proofs),paths=proofs,path_count=len(proofs),
        four_feasible_paths='user/kernel permission branch times physical address below VGA hole or above it')
"""+source[end:]
    source=source.replace('fast-normal-theorem-r4.json','fast-normal-theorem-r5.json').replace('fast-normal-contract-r4.json','fast-normal-contract-r5.json')
    put(ROOT/'prove_preparewrite_fast_r5_v56.py',source.encode())
    emit('PrepareWrite/path-method-revision-r5.json',dict(prior_expected_single_path_assertion='Incorrect harness cardinality; four feasible normal paths returned without native calls',
        replacement='Prove all four normal paths separately; no path discarded or entry domain weakened',injectivity_proofs_reused=True,
        parent_sha256=sha(ROOT/'prove_preparewrite_fast_r4_v56.py')))

if __name__=='__main__':main()
