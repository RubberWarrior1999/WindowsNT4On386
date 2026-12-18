"""Permanent multi-output regressions; all imported cases are research fixtures."""
from ssa_superopt_v34 import *
from test_superopt_v33 import run,BITS
import random,gzip

def main():
    cache=Lemmas();rows=[];negative=[]
    gdi=next(r for r in json.loads((ROOT/'superopt-v33/transfer-candidates.json').read_text()) if r['module']=='gdi32.dll' and r['location']==0x16d32)
    old=bytes.fromhex(gdi['old']);native=assemble('imul eax,edi,40',32)+old[5:];new=assemble('lea eax,[edi+edi*4];mov edx,esi;lea eax,[esi+eax*8];cmp esi,eax',32)
    assert cache.prove(old,native)['proved'] and cache.prove(old,new)['proved'];rows.append(dict(name='NT4-GDI32-16d32',old=old.hex(),alternatives=[dict(new=native.hex()),dict(new=new.hex())],source_sha256=gdi['source_sha256'],RVA=0x16d32,outputs={'eax':'40*EDI+ESI modulo2^32','edx':'ESI'}))
    wrong=assemble('lea eax,[edi+edi*4];lea eax,[esi+eax*8];cmp esi,eax',32);p=cache.prove(old,wrong);assert not p['proved'];negative.append(dict(name='missing-EDX-output',old=old.hex(),new=wrong.hex(),proof=p))
    w2k=ROOT.parent/'win2000-386-plan/reports/constant-fold-v56/target-proofs.json';data=json.loads(w2k.read_text());source=next(w for w in data['windows'] if w['name']=='ntoskrnl-twice28-with-definitions');wold=bytes.fromhex(source['old']);wnew=assemble('imul eax,edi,28;lea esi,[eax+eax-28];cmp esi,eax',32)
    assert cache.prove(wold,wnew)['proved'];rows.append(dict(name='W2K-twice28-register-definitions',old=wold.hex(),alternatives=[dict(new=wnew.hex())],source=str(w2k),source_sha256=core.sha(w2k.read_bytes()),imported_regression_only=True,
        unchanged_memory_fence=source['original_spill_between_definitions_and_slice'],memory_not_removed_or_hoisted=True))
    # The abbreviated slice cannot inherit correlations without their original
    # definitions. This negative must remain SAT on every backend revision.
    short=wold[6:];p=cache.prove(short,wnew);assert p['status']=='sat';negative.append(dict(name='twice28-missing-definitions',old=short.hex(),new=wnew.hex(),proof=p))
    xp=ROOT.parent/'xp386-port/arithmetic-386-v30/analysis/ntoskrnl.exe.cfg.json.gz';listing=json.load(gzip.open(xp,'rt'))['code'];at=next(i for i,r in enumerate(listing) if r[0]==0x6f655);context=listing[at-7:at+4]
    # Freeze the actual instruction evidence before translating the register
    # names into a self-contained, memory-free regression with all definitions.
    (SSA/'XP-twice28-context.json').write_text(json.dumps(dict(source=str(xp),sha256=core.sha(xp.read_bytes()),instructions=context,not_NT4_offsets=True),indent=2)+'\n')
    # This is the register-renamed relation variant, never a claim that an
    # omitted spill or arbitrary XP entry satisfies the relation by itself.
    xold=assemble('lea esi,[edi+edi-1];mov ecx,edi;imul esi,esi,28;imul ecx,ecx,28;cmp esi,ecx',32)
    xnew=assemble('imul ecx,edi,28;lea esi,[ecx+ecx-28];cmp esi,ecx',32);assert cache.prove(xold,xnew)['proved']
    rows.append(dict(name='XP386-twice28-actual-register-relations',old=xold.hex(),alternatives=[dict(new=xnew.hex())],imported_regression_only=True,source_context='XP-twice28-context.json',all_definitions_included=True,original_spill_is_a_separate_memory_fence=True))
    discovered=[]
    for ceiling in [8,16,32]:
        # Real eight/16/32 instruction endpoints with extra address calculations,
        # not executed NOP padding in an optimization proposal.
        extra=ceiling-len(instructions(old));program=assemble(';'.join(['lea ecx,[ecx+1]']*extra),32)+old
        r=synthesize_ssa(program,ceiling,cache);assert r['alternatives'],('no progressive result',ceiling);r['name']='GDI-affine-progressive-'+str(ceiling);discovered.append(r);rows.append(r)
    rng=random.Random(0x3428);contexts=0;proofs=[]
    for row in rows:
        for a in row['alternatives']:
            p=cache.prove(bytes.fromhex(row['old']),bytes.fromhex(a['new']));assert p['proved'];proofs.append(p)
            for n in range(12):
                values={r:rng.getrandbits(32) for r in GPRS};values['edi']=[0,1,0x7fffffff,0x80000000,0xffffffff][n%5] if n<5 else values['edi'];flags=2|(rng.getrandbits(12)&0xcd5)
                assert run(bytes.fromhex(row['old']),values,flags)==run(bytes.fromhex(a['new']),values,flags);contexts+=1
    for r in negative:
        p=r['proof']
        if p['status']=='sat':
            flags=2|sum(1<<BITS[f] for f,v in p['input_flags'].items() if v);assert run(bytes.fromhex(r['old']),p['counterexample'],flags)!=run(bytes.fromhex(r['new']),p['counterexample'],flags)
            r['SAT_independently_replayed']=True
    # A new connection proves persistence across process-local solver objects.
    fresh=Lemmas();hit=fresh.prove(old,new);assert hit['persistent_lemma_cache_hit']
    result=dict(passed=True,rows=rows,negative=negative,independent_contexts=contexts,progressive_instruction_limits=[8,16,32],persistent_cache_reopened=True,cache_hits=cache.hits,cache_misses=cache.misses,model_digest=MODEL,
        Windows_memory_fence_integration_not_certified=True,OS_integrations=0)
    (SSA/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print('SSA regressions PASS',contexts,'contexts, cached lemmas',cache.hits,flush=True)
if __name__=='__main__':main()
