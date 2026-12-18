"""Persist hot-window loader-parametric SMT queries and replay generated SATs."""
from superopt_v33 import *
from safety_superopt_v33 import execute_relocated,loader_obligation,relocation_plan
from test_superopt_v33 import run,BITS

def main():
    hot=json.loads((DEST/'hot-candidates.json').read_text());transfer=json.loads((DEST/'transfer-candidates.json').read_text());d=DEST/'proofs';d.mkdir(exist_ok=True);proofs=[];counter=[]
    for row in hot:
        old=bytes.fromhex(row['old']);oi=instructions(old)
        pe=pefile.PE(row['profiled_source'])
        for a in row['alternatives']:
            a['loader_analysis']=relocation_plan(pe,row['location'],old,bytes.fromhex(a['new']))
            a['eligible_for_relocated_value']=a['loader_analysis']['parameterized_proof']['proved']
            new=bytes.fromhex(a['new']);ni=instructions(new);os={};ns={}
            for f in a['loader_analysis']['fields']:
                x=next(i for i in oi if row['location']+i.address+i.imm_offset==f['old_rva']);y=next(i for i in ni if row['location']+i.address+i.imm_offset==f['new_rva'])
                operand=next(n for n,o in enumerate(x.operands) if o.type==X86_OP_IMM);symbol=BV(x.operands[operand].imm,32)+z.BitVec('loader_delta',32)
                os[x.address,operand]=symbol;ns[y.address,operand]=symbol
            q,lemma=loader_obligation(old,new,os,ns);status=q.check()
            key=hex(row['location'])+'-'+core.sha(new)[:20];file=d/(key+'.smt2');file.write_text(q.to_smt2())
            dependencies=[]
            if lemma:
                lf=d/(key+'-prefix-lemma.smt2');lf.write_text(lemma['query'].to_smt2());dependencies.append(dict(file=str(lf.relative_to(DEST)),sha256=core.sha(lf.read_bytes()),result=lemma['status'],used=lemma['status']=='unsat'))
            proofs.append(dict(rva=row['location'],old=row['old'],new=a['new'],file=str(file.relative_to(DEST)),sha256=core.sha(file.read_bytes()),result=str(status),arbitrary_loader_delta=True,dependencies=dependencies))
            if a['eligible_for_relocated_value']:assert status==z.unsat
    for r in hot+transfer:
        for a in r.get('rejected',[]):
            p=a['proof']
            if p['status']!='sat':continue
            mode=r.get('default_mode',32);flags=2|sum(1<<BITS[f] for f,v in p['input_flags'].items() if v)
            assert run(bytes.fromhex(r['old']),p['counterexample'],flags,mode)!=run(bytes.fromhex(a['new']),p['counterexample'],flags,mode)
            counter.append(dict(module=r['module'],rva=r['location'],old=r['old'],new=a['new'],mode=mode,proof=p,independently_replayed=True))
    (DEST/'proof-index.json').write_text(json.dumps(dict(passed=True,proofs=proofs,generated_counterexamples=counter,solver=z.get_version_string(),production_approval=False),indent=2)+'\n')
    (DEST/'hot-candidates.json').write_text(json.dumps(hot,indent=2)+'\n')
    print('SMT queries exported',len(proofs),'SAT models replayed',len(counter),flush=True)
if __name__=='__main__':main()
