"""Finite negative models for NT4 call contracts, never a machine-atomicity claim."""
from astra import *
import itertools,collections
def histories():
    # CompareExchange64 semantics. Stable operands in both calls.
    # All halves nonzero and distinct. Both expect the initial state.
    old=(1,2);new=((3,4),(5,6))
    def sequential(order):
        t=old;obs={}
        for i in order:
            obs[i]=t
            if t==old:t=new[i]
        return (obs[0],obs[1],t)
    spec=[sequential(order)for order in [(0,1),(1,0)]]
    # A successful compare writes low then high. An early low or high mismatch
    # reloads both halves. Enumerate all actual read/write schedules, including
    # the shortened low-mismatch comparison and its two reloads.
    def walk(mem,pc,lo,out,trace,shared):
        if pc==('done','done'):
            state=(*out,mem)
            yield dict(linearizable=state in spec,result=state,schedule=trace);return
        for i in (0,1):
            if pc[i]=='done':continue
            if shared and pc[1-i] not in ('test_lo','done'):continue
            step=pc[i];nxt=list(pc);obs=list(out);tmp=list(lo);t=mem
            if step=='test_lo':nxt[i]='test_hi' if mem[0]==old[0] else 'read_lo'
            if step=='test_hi':nxt[i]='write_lo' if mem[1]==old[1] else 'read_lo'
            if step=='read_lo':tmp[i]=mem[0];nxt[i]='read_hi'
            if step=='read_hi':obs[i]=(tmp[i],mem[1]);nxt[i]='done'
            if step=='write_lo':t=(new[i][0],mem[1]);nxt[i]='write_hi'
            if step=='write_hi':t=(mem[0],new[i][1]);nxt[i]='done';obs[i]=old
            yield from walk(t,tuple(nxt),tuple(tmp),tuple(obs),trace+[(i,step,t)],shared)
    rows=[]
    for shared in [True,False]:
        v=list(walk(old,('test_lo',)*2,(None,)*2,(None,)*2,[],shared))
        failed=[x for x in v if not x['linearizable']]
        dual=[x for x in failed if x['result'][:2]==(old,old)]
        torn=[x for x in failed if any(y not in [old,*new] for y in x['result'])]
        assert (not failed)==shared
        rows.append(dict(mutual_exclusion=shared,complete_schedules=len(v),nonserial=len(failed),two_successes=len(dual),torn=len(torn),witnesses=dual[:1]+torn[:1]))
    assert rows[0]['complete_schedules']==2
    return rows
def main():
    guard('NT4-CAS64-ownership')
    f=ROOT/'performance-v55/native-UP-MP-concurrency-audit.json';native=read(f)
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    fall=native['original_modules'][0]['native_fallbacks']
    for s in fall:
        assert kernel.get_data(s['start'],len(bytes.fromhex(s['bytes']))).hex()==s['bytes']
    assert kernel.get_data(0x3e40a,7).hex()=='895d00894d049d'
    assert kernel.get_data(0x3e3fe,2)==bytes.fromhex('9cfa')
    # The UP fallback restores the old flags. Native CX8 sets ZF. Exhaust both
    # incoming ZF and both outcomes rather than treating ZF as a CAS64 return.
    zf=[dict(old=old,success=hit,up_return=old,cx8_return=hit)for old,hit in itertools.product([0,1],repeat=2)]
    assert sum(x['up_return']!=x['cx8_return']for x in zf)==2
    # A specialized SList owner cannot inherit a generic double-word CAS spec.
    # CX8 pop adds 0xffff and push 0x10001. UP pop/push decrement/increment
    # the DWORD. Sequence equality is not required by the UP implementation.
    depth=3;tag=17;word=(tag<<16)|depth
    state=word;first=None
    for pairs in range(1,32769):
        state=(state+0xffff+0x10001)&0xffffffff
        if state==word:first=pairs;break
    assert first==32768
    up=(word-1+1)&0xffffffff
    assert up==word
    # No safe reference acquisition is inferred from seeing the same address.
    cases=[
      dict(kind='published_pointer',events=['writer replaces public A by sentinel','reader loads sentinel and loses valid node A','writer restores A'],violation='Reader outside protocol sees neither allowed endpoint; restoration cannot undo the read.'),
      dict(kind='reuse',events=['R reads address A with generation 1','T detaches and recycles A','T publishes A generation 2','R uses cached Next from generation 1'],violation='Same address not a reference. Need lifetime and link stability before reading Next.'),
      dict(kind='shared_lock_reentry',events=['owner acquires L','reentrant path waits on L','owner cannot run until return'],violation='Cycle. Progress differs from nonblocking CAS.'),
      dict(kind='lock_holder_descheduled',events=['owner holds L','contender spins N times','owner remains descheduled'],violation='No finite bound under an unfair scheduler. Not lock-free.'),
      dict(kind='partial_commit',events=['CLI','low store at 3E40A succeeds','high store at 3E40D faults on different page'],violation='A split store is not restartable as a unit by assumption. Require full residency, permissions and recovery. This is a negative abstract input, not an observed Windows fault.'),
      dict(kind='mixed_protocol',events=['first writer holds local lock','another DLL or native writer uses a different protocol','both observe the original pair'],violation='See enumerated histories. Lock ownership must be shared by every participant, including reentrant accesses.')]
    emit('cas64.json',dict(time=utcnow(),source=sha(Path(__file__)),audit=sha(f),stock_hashes=[r['sha256']for r in native['original_modules']],bound_fallbacks=[hex(z['start'])for z in fall],schedules=histories(),zf=zf,sequence=dict(initial=word,UP_after_one_pair=up,CX8_first_same_tag_and_depth_after_pairs=first,not_a_reachability_or_real_lifetime_claim=True),counterexamples=cases,limits='Two callers compare stable 64-bit pairs, model independent 32-bit accesses, no alias, no bus arbitration, no physical fault delivery. Covers a shared exclusion abstraction, not fairness or actual MP certification. No equivalence of raw CMPXCHG8B, specialized kernel APIs or lookaside generation.'))
    print([(r['complete_schedules'],r['nonserial'],r['two_successes'],r['torn'])for r in read(D/'cas64.json')['schedules']])
if __name__=='__main__':main()
