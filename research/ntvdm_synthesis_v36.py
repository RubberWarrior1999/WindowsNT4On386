"""Arithmetic research seeded by function heat, proved and counted separately."""
from superopt_v36 import *
def main():
    discovery=json.loads((OUT/'ntvdm-discovery.json').read_text());cache=Lemmas35();rows=[]
    for row in discovery['windows']:
        old=bytes.fromhex(row['old']);ii=instructions(old);candidates=set()
        # Commuted mask/shift is a generated proposal, never assumed flag-safe.
        if len(ii)==2 and ii[0].mnemonic=='and' and ii[1].mnemonic in ['shr','shl']:
            a,b=ii;oa,ob=a.operands,b.operands
            if oa[0].type==1 and ob[0].type==1 and oa[0].reg==ob[0].reg and oa[1].type==ob[1].type==2:
                n=ob[1].imm&31;mask=oa[1].imm&MASK;shifted=(mask>>n) if b.mnemonic=='shr' else ((mask<<n)&MASK);reg=a.reg_name(oa[0].reg)
                candidates.add(assemble(f'{b.mnemonic} {reg},{n};and {reg},{shifted}',32))
        for n,i in enumerate(ii):
            if i.mnemonic in ['add','sub'] and len(i.operands)==2 and i.operands[0].type==1 and i.operands[0].size==4 and i.operands[1].type==2:
                reg=i.reg_name(i.operands[0].reg);disp=i.operands[1].imm*(1 if i.mnemonic=='add' else -1)
                try:code=assemble(f'lea {reg},[{reg}{disp:+d}]',32);candidates.add(b''.join(code if j==n else bytes(q.bytes) for j,q in enumerate(ii)))
                except Exception:pass
        if len(ii)<=8:
            for raw,_ in joint_candidates(old,12):candidates.add(raw)
        alternatives=[]
        for raw in sorted(candidates):
            if raw==old:continue
            p=cache.prove(old,raw);alternatives.append(dict(new=raw.hex(),length=len(raw),proof=p,integration_eligible=False))
        rows.append(dict(row,alternatives=alternatives,candidate_count_not_function_count=True))
    atomic_json(OUT/'ntvdm-synthesis.json',dict(rows=rows,proved=sum(a['proof']['proved'] for r in rows for a in r['alternatives']),UNKNOWN=sum(a['proof']['status']=='unknown' for r in rows for a in r['alternatives']),scope='Bounded ten discovered prefixes; no extrapolated candidate frequencies'))
    print('NTVDM candidate proof pass complete',flush=True)
if __name__=='__main__':main()
