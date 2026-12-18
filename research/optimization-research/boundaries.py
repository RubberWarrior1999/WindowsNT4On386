"""Private generation/eligibility and transfer-boundary counterexamples."""
from astra import *
from itertools import combinations,product
from collections import Counter
def lifecycle():
    # Observable snapshot, pins and release abstract events. Writers keep address constant.
    summary=[];cases=[]
    for policy in ('address','generation_once','pinned','pinned_and_permission'):
        counts=Counter()
        for slots in combinations(range(7),4):
            # read object token, validate and acquire, consume, drop reference
            steps=iter('RACD');other=iter('FNV')
            sched=''.join(next(steps) if i in slots else next(other) for i in range(7))
            gen=1;active=True;pin=False;allowed=True;expect=None;acquired=False;retired=False
            for op in sched:
                if op=='R':expect=gen if active else None
                if op=='A':
                    acquired=expect is not None and active and (policy=='address' or gen==expect)
                    pin=acquired and policy.startswith('pinned')
                if op=='F':
                    if not pin:active=False;retired=True
                if op=='N' and retired:gen+=1;active=True;allowed=True
                if op=='V':allowed=False
                if op=='C':
                    if not acquired:kind='rejected'
                    elif not active or expect!=gen:kind='stale'
                    elif not allowed:kind='rejected_permission' if policy=='pinned_and_permission'else 'revoked'
                    else:kind='valid'
                    counts[kind]+=1
                    if counts[kind]==1:cases.append(dict(policy=policy,type=kind,events=sched))
                if op=='D':pin=False
        assert sum(counts.values())==35
        summary.append(dict(policy=policy,results=counts))
    assert summary[1]['results']['stale'] and not summary[2]['results']['stale'] and summary[2]['results']['revoked']
    assert not summary[3]['results']['stale'] and not summary[3]['results']['revoked']
    return dict(summary=summary,witnesses=cases,events='R snapshot generation, A validate/acquire, C consume, D release. F retire only if unpinned, N new generation at same address if retired, V revoke permission. Monotonic generation, no wrap, validation atomic with pin and permissions checked atomically with use only in last model. No NT scheduler or allocator proof.')
def main():
    guard('generation and layout',25)
    out=[]
    for r in read(S/'branch-input.json')['db']:
        a=int(r['site'],16);s=bytes.fromhex(r['entry'])[-5:];t=bytes.fromhex(r['redirect'])
        decode=lambda b:a+5+int.from_bytes(b[1:],'little',signed=True)
        assert decode(s)==int(r['via'],16) and decode(t)==int(r['dest'],16)
        mixed=set(bytes(b)for b in product(*[set(z)for z in zip(s,t)]))-{s,t}
        out.append(dict(site=hex(a),diff=sum(i!=j for i,j in zip(s,t)),other_targets=sorted(hex(decode(b)) for b in mixed)))
    assert [len(e['other_targets']) for e in out]==[2,0,0]
    data=read(D/'pit/am386-dx40/plan.json')['opts']
    v={x['name']:bytes.fromhex(x['trampoline']) for x in data}
    assert v['NT_guard'][25:29].hex()=='744f619d' and v['NT_fused_model'][25:29]==v['NT_guard'][:4]
    emit('boundaries.json',dict(time=utcnow(),lifetimes=lifecycle(),direct=out,exclusions=['Byte mixtures are a conservative negative model, not observed tearing. Even single-byte changes lack an activation guarantee.','Guard 0xf7319 JE/POPAD/POPFD live until selection. A stale transfer after fusion can skip frame restoration. Quiescence, all incoming edges, CPU selection, cache visibility and rollback remain mandatory.']))
    print(out,lifecycle()['summary'])
if __name__=='__main__':main()

