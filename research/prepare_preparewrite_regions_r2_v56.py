from v56_common import *

def main():
    source=(ROOT/'prove_preparewrite_fast_v56.py').read_text()
    old="""inject=prove('PrepareWrite-fast-region-injectivity',pre,z3.Not(z3.Distinct(*points)),timeout_ms=30000)
    emit('PrepareWrite/fast-region-injectivity.json',inject);assert inject['accepted']"""
    new="""def pair_prove(name,domain,violation):
        suffix=name.removeprefix('PrepareWrite-r2-')
        path=OUT/('PrepareWrite/r2-injectivity-'+suffix+'.json')
        if not path.exists():return prove(name,domain,violation)
        accepted=read(path);assert accepted['accepted'] and accepted['name']==name
        for label,expression in [('entry-domain',domain),('violation',z3.And(domain,violation))]:
            solver=z3.Solver();solver.add(expression)
            saved=accepted['entry_domain'if label=='entry-domain'else'violation']
            assert sha(Path(saved['path']))==saved['sha256'],(name,label,'stored proof hash mismatch')
            parsed=z3.And(*z3.parse_smt2_file(saved['path']))
            assert z3.eq(z3.simplify(parsed),z3.simplify(expression)),(name,label,'proof cache AST mismatch')
        return accepted
    parts=[]
    for n,(name,a,lo,hi)in enumerate(regions):
        i=z3.BitVec('PW_offset_i_'+name,32);j=z3.BitVec('PW_offset_j_'+name,32)
        domain=z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi-lo),i!=j)
        part=pair_prove('PrepareWrite-r2-intra-'+name,domain,a+lo+i==a+lo+j)
        emit('PrepareWrite/r2-injectivity-intra-'+name+'.json',part);assert part['accepted'];parts.append(part)
        for name2,b,lo2,hi2 in regions[:n]:
            domain=z3.And(pre,z3.ULT(i,hi-lo),z3.ULT(j,hi2-lo2))
            part=pair_prove('PrepareWrite-r2-cross-'+name+'-'+name2,domain,a+lo+i==b+lo2+j)
            emit('PrepareWrite/r2-injectivity-cross-'+name+'-'+name2+'.json',part);assert part['accepted'];parts.append(part)
    inject=dict(method='All bounded within-region and cross-region offset pairs; implies finite-cell injectivity',parts=parts,
        accepted=all(p['accepted']for p in parts),prior_monolithic_UNKNOWN_preserved=True)
    emit('PrepareWrite/fast-region-injectivity-r2.json',inject)"""
    assert old in source;source=source.replace(old,new).replace("'PrepareWrite-same-page-present-writable-fast-normal'","'PrepareWrite-r2-same-page-present-writable-fast-normal'")
    source=source.replace("'PrepareWrite/fast-normal-theorem.json'","'PrepareWrite/fast-normal-theorem-r2.json'").replace("'PrepareWrite/fast-normal-contract.json'","'PrepareWrite/fast-normal-contract-r2.json'")
    source=source.replace('import symbolic_preparewrite_v56 as e','import symbolic_preparewrite_r2_v56 as e')
    source=source.replace("'PrepareWrite-r2-same-page-present-writable-fast-normal'","'PrepareWrite-r3-same-page-present-writable-fast-normal'")
    source=source.replace('fast-normal-theorem-r2.json','fast-normal-theorem-r3.json').replace('fast-normal-contract-r2.json','fast-normal-contract-r3.json')
    source=source.replace('fast-normal-theorem-r3.json','fast-normal-theorem-r4.json').replace('fast-normal-contract-r3.json','fast-normal-contract-r4.json').replace('PrepareWrite-r3-same-page','PrepareWrite-r4-same-page')
    put(ROOT/'prove_preparewrite_fast_r4_v56.py',source.encode())
    emit('PrepareWrite/region-method-revision-r4.json',dict(reason='Monolithic 248-cell Distinct query timed out after30s; no admission from UNKNOWN',
        previous='fast-region-injectivity.json',replacement='Fifteen generic bounded offset-pair theorems',same_code_and_normal_entry_domain=True,
        accepted_pair_theorems_reused_after_stored_hash_and_parsed_AST_check=True,prior_decoder_TEST_failure_preserved=True,
        revision3_byte_text_cache_mismatch_not_a_mathematical_counterexample=True))

if __name__=='__main__':main()
