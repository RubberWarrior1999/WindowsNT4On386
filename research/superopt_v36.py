"""Correlated multi-output synthesis, USER32 contracts, NTVDM site discovery."""
from superopt_v34 import *
from cache_cas_v35 import Lemmas35,STORE,atomic_json
from proof_registers_v35 import pure35
import copy,random
OUT=ROOT/'superopt-v36';OUT.mkdir(exist_ok=True)
OLD=bytes.fromhex('8bc76bc0066bff0583c004')
VARIANTS={'prior_A':'6bc7066bff050504000000','prior_B':'6bc7068d3cbf0504000000','compact9':'6bc7068d3cbf83c004','no_imul11':'8d047f01c08d3cbf83c004'}

def prove_user():
    from test_superopt_v33 import run
    p=ROOT/'maxperf-v30/revision2/profile386/full/user32.dll';data=p.read_bytes();pe=pefile.PE(data=data)
    assert pe.get_data(0x222fc,len(OLD))==OLD
    cache=Lemmas35();rows=[];rng=random.Random(0x36222fc)
    for name,hexcode in VARIANTS.items():
        new=bytes.fromhex(hexcode);proof=cache.prove(OLD,new);assert proof['proved']
        cases=[]
        for value in [0,1,2,0x7fffffff,0x80000000,0xffffffff]+[rng.getrandbits(32) for _ in range(64)]:
            inputs={r:rng.getrandbits(32) for r in GPRS};inputs['edi']=value;flags=2|(rng.getrandbits(12)&0xcd5)
            assert run(OLD,inputs,flags)==run(new,inputs,flags);cases.append(value)
        rows.append(dict(name=name,module='user32.dll',rva=0x222fc,file_offset=pe.get_offset_from_rva(0x222fc),source_sha256=core.sha(data),old=OLD.hex(),new=hexcode,old_length=len(OLD),new_length=len(new),bytes_saved=len(OLD)-len(new),frequency=None,proof=proof,independent_contexts=len(cases),
            final_contract=dict(eax='6*EDI_initial+4 modulo 2^32',edi='5*EDI_initial modulo 2^32',unchanged=['ebx','ecx','edx','esi','ebp','esp'],arithmetic_flags='CF/PF/AF/ZF/SF/OF of ADD32(6*EDI_initial,4)',other_EFLAGS='Unmodified by admitted instructions',precondition='true'),
            placement_contract=dict(same_outer_size=len(new)==len(OLD),internal_boundaries_preserved=False,repack_successors=len(new)!=len(OLD),code_byte_observers_closed=False,instruction_fetch_recovery_certified=False,data_memory_accesses=0,production_eligible=False)))
    atomic_json(OUT/'exact-all-catalog.json',dict(passed=True,rows=rows))
    atomic_json(OUT/'errata.json',dict(original=OLD.hex(),correct_lengths={**{k:len(bytes.fromhex(v)) for k,v in VARIANTS.items()},'original':len(OLD)},prior_human_documents_said=10,prior_machine_catalogs_used_decoded_byte_lengths=True,correction='Original and prior A/B are 11 bytes; compact9 recovers 2 bytes; no_imul11 is exact-size',historical_objects_preserved=True))
    print('USER32: four full-state UNSAT proofs; 280 independent contexts',flush=True)

def joint_candidates(old,limit=150):
    """Bidirectional affine search across every modified output, sharing anchors.

    Goals are inferred from SSA bitvectors, not hardcoded multipliers. The final
    flag-producing instruction stays unchanged; full-state SMT is still required.
    """
    ii=instructions(old)
    if len(ii)<2:return []
    tail=bytes(ii[-1].bytes);state=pure35(old[:-len(tail)]);goals={}
    for reg in GPRS:
        expr=z.simplify(state['regs'][reg])
        if not z.eq(expr,z.BitVec(reg,32)):
            v=vector(expr)
            if v is None or reg=='esp':return []
            goals[reg]=v
    if not 2<=len(goals)<=4:return []
    seeds=[(b'',dict(INITIAL),'initial SSA versions')];anchors=set(goals.values())
    # Generate signed affine common components and divisors, rather than only
    # products requested by one output. No free scratch registers are assumed.
    for a,b in itertools.combinations(goals.values(),2):
        anchors.update([addv(a,b),subv(a,b),subv(b,a)])
    for goal in list(anchors):
        for factor in [2,3,4,5,8,9]:
            if all(signed(v)%factor==0 for v in goal):anchors.add(tuple((signed(v)//factor)&MASK for v in goal))
    for anchor in sorted(anchors,key=lambda v:sum(abs(signed(x)) for x in v))[:24]:
        for dest in goals:
            for raw in direct(dest,anchor,INITIAL):
                if raw:
                    current=dict(INITIAL);current[dest]=anchor;seeds.append((raw,current,'shared SSA affine anchor '+dest))
    candidates={}
    for order in itertools.permutations(goals):
        for raw,values,why in seeds:
            plans=[(raw,values)]
            for dest in order:
                nextplans=[]
                for prefix,current in plans:
                    for code in forms(dest,goals[dest],current,2):
                        after=dict(current);after[dest]=goals[dest];nextplans.append((prefix+code,after))
                # Retain both a size and heuristic-cost beam. Actual PIT timing
                # decides CPU profitability later; this is only search ordering.
                plans=[];seen=set()
                for item in sorted(nextplans,key=lambda x:(len(x[0]),reference.estimate(x[0])))[:3]+sorted(nextplans,key=lambda x:(reference.estimate(x[0]),len(x[0])))[:3]:
                    if item[0] not in seen:plans.append(item);seen.add(item[0])
            for body,current in plans:
                if body+tail!=old and all(current[r]==goal for r,goal in goals.items()):candidates[body+tail]=why+' order '+','.join(order)
    return [(raw,why) for raw,why in sorted(candidates.items(),key=lambda x:(len(x[0]),reference.estimate(x[0]),x[0]))[:limit]]

def synthesis():
    cache=Lemmas35();fixtures=[('USER32-6-and-5',OLD),('correlated-double28',assemble('mov eax,edi;imul eax,eax,28;mov ebx,edi;imul ebx,ebx,28;cmp eax,ebx',32)),('correlated-12-and-24',assemble('imul eax,esi,12;imul edx,esi,24;cmp eax,edx',32)),('correlated-14-and-28',assemble('imul eax,esi,14;imul edx,esi,28;cmp eax,edx',32))];results=[]
    for name,old in fixtures:
        candidates=joint_candidates(old,72);approved=[];rejected=[]
        for raw,why in candidates:
            p=cache.prove(old,raw);item=dict(new=raw.hex(),length=len(raw),IMUL_count=sum(i.mnemonic=='imul' for i in instructions(raw)),proof=p,generator=why)
            (approved if p['proved'] else rejected).append(item)
        assert approved and any(a['IMUL_count']==0 for a in approved),(name,len(candidates))
        results.append(dict(name=name,old=old.hex(),approved=approved,rejected=rejected,actual_OS_site=name.startswith('USER32'),other_fixtures_not_OS_integration=True,search_complete=False))
        print('Joint SSA',name,len(approved),'proved',flush=True)
    atomic_json(OUT/'joint-synthesis.json',dict(passed=True,results=results,multiple_outputs=True,strict_backend_unchanged=True))

def discover_ntvdm():
    from arithmetic_lite_v23 import decode_lite
    source=ROOT/'superopt-v35/loaded-payloads/ntvdm.exe';raw=source.read_bytes();pe,d,protected,reach=decode_lite(raw)
    freq=json.loads((ROOT/'superopt-v35/frequency-profile-r5.json').read_text());entries=sorted([r for r in freq['targets'] if r['module']=='ntvdm.exe' and r['frequency_eligible'] and r['kind']=='function-entry'],key=lambda r:-r['hits']);positive=[r for r in entries if r['hits']];assert sum(r['hits'] for r in positive)==102805
    windows={}
    for entry in positive[:50]:
        pc=entry['rva'];budget=0;body=[]
        # Straight-line reachable prefix only. Function-entry counts are hints,
        # never copied into candidate-window counts, even inside that function.
        while pc in reach and pc in d.ins and budget<96:
            i=d[pc];budget+=1
            if i.mnemonic.startswith('j') or i.mnemonic in ['call','ret','retf','iret','int']:break
            try:pure35(bytes(i.bytes));body.append(i)
            except (ValueError,z.Z3Exception):body=[]
            if len(body)>=2 and any(q.mnemonic in ['imul','lea','shl','shr','and','movzx','movsx'] for q in body):
                seq=body[-8:];old=b''.join(bytes(q.bytes) for q in seq);start=pc+ i.size-len(old)
                if len(old)<=64:windows[start]=dict(module='ntvdm.exe',rva=start,old=old.hex(),source_sha256=core.sha(raw),function_entry=entry['rva'],function_entry_hits=entry['hits'],candidate_frequency=None,kind='arithmetic-window',rooted_decode_evidence=True)
            pc+=i.size
    atomic_json(OUT/'ntvdm-discovery.json',dict(prior_verified_function_entries=102805,windows=list(windows.values()),scope='Top 50 observed rooted entries, first straight-line prefix <=96 instructions; not whole-module coverage',function_counts_not_candidate_counts=True))
    print('NTVDM arithmetic windows to profile',len(windows),flush=True)

if __name__=='__main__':{'prove':prove_user,'synthesize':synthesis,'discover':discover_ntvdm}[sys.argv[1]]()
