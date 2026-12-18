"""Preserve historical reports; supply corrected cycle/status deltas and SMT files."""
from boolean_v24 import *
import hashlib

def main():
    folder=ROOT/'boolean-v24';assert json.loads((folder/'full-cd/summary.json').read_text())['complete']
    passes={};deltas=[];sources=[]
    for label,files in [('priority-basic',list(folder.glob('*.json'))),('priority-advanced',list((folder/'advanced').glob('*.json'))),('full-CD-basic',list((folder/'full-cd').glob('*.json')))]:
        counts=collections.Counter()
        for path in sorted(files):
            r=json.loads(path.read_text())
            if not isinstance(r,dict) or not all(k in r for k in ['sha256','attempted_windows','candidates']):continue
            counts['modules']+=1;counts['attempted_windows']+=r['attempted_windows'];sources.append(dict(report=str(path.relative_to(ROOT)),sha256=hashlib.sha256(path.read_bytes()).hexdigest()))
            for n,row in enumerate(r['candidates']):
                old=cycles386(decode(bytes.fromhex(row['original'])));new=cycles386(decode(bytes.fromhex(row['new_bytes'])));reasons=[q for q in row['reasons'] if q!='no_core_cycle_saving']
                if old is not None and new>=old:reasons.append('no_core_cycle_saving')
                status='rejected' if reasons else 'value_and_flags_qualified';counts['qualified' if status=='value_and_flags_qualified' else 'rejected']+=1
                values=dict(old_core_cycles_386=old,new_core_cycles_386=new,core_cycles_saved_386=old-new if old is not None and new is not None else None,status=status,reasons=reasons)
                changed={k:dict(previous=row.get(k),corrected=v) for k,v in values.items() if row.get(k)!=v}
                if changed:deltas.append(dict(report=str(path.relative_to(ROOT)),candidate_index=n,module=row['module'],rva=row['rva'],changes=changed))
        passes[label]=dict(counts,installed=0)
    result=dict(passes=passes,corrected_fields=deltas,source_reports=sources,historical_reports_preserved=True,cycle_model='80386 register core: ALU/NOT/MOV/LEA=2; MOVZX/MOVSX/XCHG/BT=3; BTS/BTR/BTC=6; raw BSWAP undefined on 386 => unknown. Prefix/fetch/wait-state cost is separate and final emitted encodings require measurement.',qualification_is_not_release_approval=True)
    (folder/'normalized-cycle-ledger.json').write_text(json.dumps(result,indent=2)+'\n')
    proofdir=folder/'smt-proofs';proofdir.mkdir(exist_ok=True);proofs=[]
    groups=[('single-exact',json.loads((folder/'exact-size-candidates.json').read_text())['candidates']),('partial-mask-exact',json.loads((folder/'partial-mask-exact-candidates.json').read_text())['candidates'])]
    for group,rows in groups:
        for n,r in enumerate(rows):
            old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement']);pr=prove(old,new);assert pr
            a,af,au=model(old);b,bf,bu=model(new);terms=[a[k]!=b[k] for k in GPRS]+[af[k]!=bf[k] for k in FLAGS if k not in pr['flags_requiring_kill']]
            solver=z.Solver();solver.set(timeout=1000);solver.add(z.Or(*terms));assert solver.check()==z.unsat
            name=group+'-'+r['module']+'-'+hex(r['rva'])+'-'+str(n)+'.smt2';header='; Original bytes: '+old.hex()+'\n; New bytes: '+new.hex()+'\n; Flags needing separate CFG kill: '+','.join(pr['flags_requiring_kill'])+'\n; Expected result: unsat\n'
            (proofdir/name).write_text(header+solver.to_smt2());proofs.append(dict(module=r['module'],rva=r['rva'],group=group,SMT_file=name,result='unsat',flags_requiring_CFG_kill=pr['flags_requiring_kill'],installed=False))
    (proofdir/'index.json').write_text(json.dumps(dict(proofs=proofs,solver=z.get_version_string(),all_GPR_bits=256,preserves_full_undefined_flag_nondeterminism=False,undefined_flags_require_external_defined_kill=True),indent=2)+'\n')
    print('Normalized counts',passes,'timing/status deltas',len(deltas),'exported SMT proofs',len(proofs),flush=True)

if __name__=='__main__':main()
