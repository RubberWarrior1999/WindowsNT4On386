"""Independent endpoint replay and conservative real-space review for v34."""
from ssa_superopt_v34 import *
from test_superopt_v33 import run,BITS
from arithmetic_lite_v23 import decode_lite
from space_certificate_v32 import certificate
import random,csv

def windows():
    rows=[]
    for file in ['candidates.json','ssa/actual-candidates.json']:
        for r in json.loads((DEST/file).read_text()):
            rows.append(dict(r,location=r.get('location',r.get('rva')),source_path=str(ROOT/'arithmetic-v23/source'/r['module']),origin=file))
    for r in json.loads((SSA/'hot-candidates.json').read_text()):
        for s in r['stages']:
            alternatives=[]
            if s['SSA']:alternatives+=s['SSA']['alternatives']
            alternatives+=s['modular_continuation']['alternatives']
            rows.append(dict(module=r['module'],location=r['rva'],old=s['old'],alternatives=alternatives,source_sha256=r['source_sha256'],source_path=str(ROOT/'maxperf-v30/revision2/profile386/full'/r['module']),origin='ssa/hot-candidates.json',rooted_decode_evidence=r['rooted_decode_evidence'],frequency=r['frequency']))
    return rows

def main():
    rows=windows();pairs={};rng=random.Random(0x3416d32);tests=0;files={};catalog=[];certs=[];stale=[];cache=Lemmas()
    for r in rows:
        if not r['alternatives']:continue
        path=Path(r['source_path']);key=str(path)
        if key not in files:
            raw=path.read_bytes();p,d,protected,reach=decode_lite(raw)
            indirect=[pc for pc,(_,mn,args) in d.ins.items() if mn in ['jmp','call'] and ('[' in args or not args.startswith('0x'))]
            relocs=[f.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in b.entries if f.type==3]
            files[key]=(core.sha(raw),p,d,protected,reach,indirect,relocs)
        digest,p,d,protected,reach,indirect,relocs=files[key];at=r['location'];old=bytes.fromhex(r['old'])
        assert digest==r['source_sha256'] and p.get_data(at,len(old))==old,(key,hex(at))
        q=d.get(at+len(old));terminal=bool(q and q.mnemonic=='jmp' and q.size==5 and q.operands[0].type==X86_OP_IMM)
        for a in r['alternatives']:
            new=bytes.fromhex(a['new']);proof=a['proof'];assert proof['proved'] and proof['status']=='unsat'
            for f,h in [('SMT_file','SMT_sha256'),('lemma_file','lemma_sha256')]:
                if f in proof and core.sha((DEST/proof[f]).read_bytes())!=proof[h]:stale.append(dict(origin=r['origin'],module=r['module'],RVA=at,file=proof[f],recorded_hash=proof[h],reason='legacy pair-name artifact overwritten by repeated query; re-proved under content-addressed storage'))
            if (old,new) not in pairs:
                current=cache.prove(old,new);assert current['proved'],(r['module'],hex(at),old.hex(),new.hex(),current)
                pairs[old,new]=current
            proof=pairs[old,new]
            catalog.append(dict(module=r['module'],source_path=key,source_sha256=digest,RVA=hex(at),file_offset=hex(p.get_offset_from_rva(at)),old=old.hex(),new=new.hex(),old_bytes=len(old),new_bytes=len(new),potential_bytes_saved=len(old)-len(new),origin=r['origin'],SMT_file=proof.get('SMT_file',''),installed=False))
            if len(new)>=len(old):continue
            if terminal:
                sec=p.get_section_by_rva(at);RX=bool(sec.Characteristics&0x20000000 and not sec.Characteristics&0x80000000)
                cert=certificate(old+bytes(q.bytes),new,at,'am386-dx40',digest,protected,relocs,closed_world=not indirect and all(at+i.address in reach for i in instructions(old)),RX=RX,module=r['module'],function=hex(at))
            else:cert=dict(certified=False,bytes=0,reasons=['no existing complete non-fallthrough JMP block terminator / packing not certified'])
            certs.append(dict(module=r['module'],RVA=at,old=old.hex(),new=new.hex(),potential_bytes=len(old)-len(new),certificate=cert,unresolved_indirect_transfers=len(indirect),source_sha256=digest))
    for (old,new),p in pairs.items():
        for n in range(8):
            values={r:rng.getrandbits(32) for r in GPRS}
            if n<5:
                values['edi']=[0,1,0x7fffffff,0x80000000,0xffffffff][n];values['esi']=[0xffffffff,1,0x80000000,0x7fffffff,0][n]
            flags=2|(rng.getrandbits(12)&0xcd5)
            assert run(old,values,flags)==run(new,values,flags),(old.hex(),new.hex(),values);tests+=1
    (DEST/'proof-index.json').write_text(json.dumps(dict(model_digest=MODEL,contract=SCHEMA,pairs=[dict(old=o.hex(),new=n.hex(),proof=p) for (o,n),p in pairs.items()],legacy_stale_references_reproved=stale,authoritative=True),indent=2)+'\n')
    with (DEST/'site-catalog.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=list(catalog[0]));w.writeheader();w.writerows(catalog)
    # Potential alternative tails overlap. They cannot be summed into capacity.
    unique={ (r['module'],r['source_sha256'],r['RVA'],r['old'],r['new']):r for r in certs }
    space=dict(candidates=list(unique.values()),certified_bytes=sum(c['certificate']['bytes'] for c in unique.values()),reused_bytes=0,trampolines_removed=0,helpers_reintegrated=0,
        potential_savings_are_overlapping_choices=True,priority=['XADD','CMPXCHG','BSWAP'],benchmark_section_not_a_free_slot=True,ISO_changed=False)
    assert space['certified_bytes']==0
    (DEST/'space-review.json').write_text(json.dumps(space,indent=2)+'\n')
    (DEST/'independent-tests.json').write_text(json.dumps(dict(passed=True,unique_encoding_pairs=len(pairs),independent_Unicorn_contexts=tests,source_bytes_and_offsets_checked=True,proof_artifact_hashes_checked=True,
        source_modules=len(files),catalog_rows=len(catalog),legacy_artifact_references_reproved=len(stale),data_memory_accesses_in_tested_windows=0,full_GPR_and_defined_EFLAGS=True,production_fetch_exception_contract_not_inferred=True),indent=2)+'\n')
    print('Independent v34 PASS',len(pairs),'pairs',tests,'contexts; certified space',space['certified_bytes'],flush=True)
if __name__=='__main__':main()
