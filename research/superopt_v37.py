"""Frequency-led SSA contexts and explicit caller/branch evidence."""
from superopt_v36 import *
from arithmetic_lite_v23 import decode_lite
from ssa_exact_v35 import exact_encodings,portable,permutations
from exact_catalog_v35 import encodings
from classify_pareto_v35 import filler_offsets
import time
OUT=ROOT/'superopt-v37';OUT.mkdir(exist_ok=True)

def context_audit():
    raw=(ROOT/'superopt-v36/loaded-payloads/ntvdm.exe').read_bytes();pe,d,protected,reach=decode_lite(raw);freq=json.loads((ROOT/'superopt-v36/frequency-profile-r3.json').read_text());sites=[t for t in freq['targets'] if t['module']=='ntvdm.exe' and t['kind']=='arithmetic-window'];assert sum(t['hits'] for t in sites)==1388
    rows=[]
    for at in [0x1896,0x1610,0x1940,0x3298]:
        hit=next(t['hits'] for t in sites if t['rva']==at);stages=[]
        for ceiling in [8,16,32]:
            pc=at;seq=[];islands=[];current=[];divisions=[]
            for _ in range(ceiling):
                if pc not in d or pc not in reach:break
                i=d[pc];rec=dict(rva=pc,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str,shared_entry=pc in protected)
                try:pure35(bytes(i.bytes));rec['kind']='pure';current.append(i)
                except (ValueError,z.Z3Exception):
                    rec['kind']='memory/control/unsupported fence'
                    if current:islands.append(dict(rva=current[0].address,old=b''.join(bytes(q.bytes) for q in current).hex()));current=[]
                if i.mnemonic in ['div','idiv']:divisions.append(pc)
                seq.append(rec);pc+=i.size
                if i.mnemonic.startswith(('ret','j','loop')):break
            if current:islands.append(dict(rva=current[0].address,old=b''.join(bytes(q.bytes) for q in current).hex()))
            stages.append(dict(ceiling=ceiling,instructions=seq,islands=islands,DIV_IDIV_sites=divisions,memory_and_calls_preserved_as_fences=True))
        rows.append(dict(rva=at,frequency=hit,source_sha256=core.sha(raw),stages=stages))
    # Direct calls reached by the context are described separately; no saved
    # numerator/divisor correlation is imported across a call or a memory read.
    calls=[]
    for row in rows:
        for rec in row['stages'][-1]['instructions']:
            i=d[rec['rva']]
            if i.mnemonic=='call' and i.operands[0].type==2:
                target=i.operands[0].imm;body=[];pc=target
                for _ in range(96):
                    if pc not in d:break
                    q=d[pc];body.append(dict(rva=pc,bytes=bytes(q.bytes).hex(),asm=q.mnemonic+' '+q.op_str));pc+=q.size
                    if q.mnemonic.startswith('ret'):break
                calls.append(dict(caller=rec['rva'],target=target,body=body,DIV_IDIV=[r for r in body if r['asm'].startswith(('div ','idiv '))],saved_operand_relations_proven=False))
    atomic_json(OUT/'contexts.json',dict(rows=rows,total_selected_window_hits=1388,top_three_hits=sum(r['frequency'] for r in rows[:3]),top_three_fraction=1019/1388,callees=calls))

def search():
    cache=Lemmas35();data=json.loads((OUT/'contexts.json').read_text());results=[];seen=set()
    for row in sorted(data['rows'],key=lambda r:-r['frequency']):
        previous_gain=None
        for stage in row['stages']:
            started=time.monotonic();fresh=[];gain=0;queries=0;policy_seconds={8:12,16:24,32:40}[stage['ceiling']]
            # Only escalate when a larger context adds genuinely new pure SSA
            # islands or a prior stage has found a size-improving alternative.
            todo=[i for i in stage['islands'] if len(instructions(bytes.fromhex(i['old'])))>=2 and (i['rva'],i['old']) not in seen]
            if not todo:
                results.append(dict(site=row['rva'],ceiling=stage['ceiling'],frequency=row['frequency'],queries=0,status='no new pure context; deeper budget not spent',marginal_new_frontier=0));continue
            for island in todo:
                seen.add((island['rva'],island['old']));old=bytes.fromhex(island['old']);ii=instructions(old);proposals=set();why={}
                # Multi-output affine search and XCHG permutations use the same
                # complete-state oracle; flags and partial writes are not waived.
                for code,reason in joint_candidates(old,24):proposals.add(code);why[code]=reason
                for n in range(len(ii)-1):
                    code=b''.join(bytes(ii[n+1].bytes) if j==n else bytes(ii[n].bytes) if j==n+1 else bytes(v.bytes) for j,v in enumerate(ii));proposals.add(code)
                # Prefix/suffix XCHG is a proposal, not a scratch-register license.
                for a,b in [('eax','ecx'),('eax','esi'),('eax','edi')]:
                    swap=assemble('xchg '+a+','+b,32);proposals.add(swap+old+swap)
                for n,i in enumerate(ii):
                    for code in encodings(i):proposals.add(b''.join(code if j==n else bytes(q.bytes) for j,q in enumerate(ii)))
                if island['rva']==0x3298:proposals.add(bytes.fromhex('8d760f83e6f0'))
                if island['rva']==0x1896:proposals.add(bytes.fromhex('c1e80983e001'))
                checked=[]
                for code in sorted(proposals,key=lambda q:(len(q)!=len(old),len(q),q))[:80]:
                    if code==old:continue
                    try:pure35(code)
                    except (ValueError,z.Z3Exception):continue
                    p=cache.prove(old,code);queries+=1
                    filler=filler_offsets(code) if p['proved'] else []
                    benefit=p['proved'] and not filler and len(code)<len(old);gain+=int(benefit)
                    checked.append(dict(new=code.hex(),length=len(code),same_size=len(code)==len(old),proof=p,semantic_fillers=filler,production_eligible=False))
                    if time.monotonic()-started>=policy_seconds:break
                fresh.append(dict(**island,alternatives=checked,frequency=None if island['rva']!=row['rva'] else row['frequency'],frequency_not_inferred_for_other_islands=True))
                if time.monotonic()-started>=policy_seconds:break
            elapsed=time.monotonic()-started;results.append(dict(site=row['rva'],ceiling=stage['ceiling'],frequency=row['frequency'],queries=queries,islands=fresh,elapsed_seconds=elapsed,marginal_new_frontier=gain,weighted_marginal_yield=gain*row['frequency']/max(elapsed,.001),allocated_seconds=policy_seconds,search_complete=False));print('SSA37',hex(row['rva']),stage['ceiling'],queries,gain,flush=True)
    atomic_json(OUT/'search.json',dict(results=results,adaptive_policy='New-context admission; bounded stage budgets 12/24/40 s; measure novel size gains per host second weighted by real site frequency. No budget spent repeating identical contexts.',DIV_IDIV_rewrite_approved=0,unproved_call_relations_not_imported=True))

def callers():
    raw=(ROOT/'superopt-v36/loaded-payloads/user32.dll').read_bytes();pe,d,protected,reach=decode_lite(raw);exports={e.address:e.name.decode(errors='replace') for e in pe.DIRECTORY_ENTRY_EXPORT.symbols if e.name and not e.forwarder};root=0x21ec2
    direct={}
    for a in reach:
        i=d[a]
        if i.mnemonic=='call' and i.operands[0].type==2:direct.setdefault(i.operands[0].imm,[]).append(a)
    roots=sorted(set(exports)|{pe.OPTIONAL_HEADER.AddressOfEntryPoint}|set(direct));edges=[];todo=[root];seen=set()
    for depth in range(4):
        nxt=[]
        for target in todo:
            if target in seen:continue
            seen.add(target)
            for site in direct.get(target,[]):
                owner=max((r for r in roots if r<=site),default=0);edges.append(dict(call_rva=site,target=target,nearest_root=owner,export_name=exports.get(owner),owner_is_candidate_not_exclusive_function_extent=True));nxt.append(owner)
        todo=nxt
    # Local CFG with direct successors; indirect edges remain explicitly open.
    nodes=[]
    for a in sorted(reach):
        if not root<=a<0x22400:continue
        i=d[a];successors=[]
        if not i.mnemonic.startswith('ret') and i.mnemonic!='jmp':successors.append(a+i.size)
        if i.mnemonic.startswith(('j','loop')) and i.operands[0].type==2:successors.append(i.operands[0].imm)
        nodes.append(dict(rva=a,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str,successors=successors))
    exports_near=lambda at:[dict(rva=k,name=v) for k,v in exports.items() if k==at]
    atomic_json(OUT/'USER32-callers-CFG.json',dict(source_sha256=core.sha(raw),target=0x222fc,entry=root,entry_export=exports[root],caller_edges=edges,CFG=nodes,
        immediate_gate=dict(compare_rva=0x222ec,branch_rva=0x222ee,skip_target=0x22361,skip='signed ECX <= signed EDI',enter='signed ECX > signed EDI',prefix_to_window=['EDI=[EBP-0xA4]','EDI-= [EBP-0xAC]']),
        input_hypothesis='ECX is calculated dialog/text extent plus borders; EDI is available extent. Deliberately many explicit text lines and a smaller work area target overflow instead of repeating fitting text.',
        unresolved=['indirect callers','exclusive function ownership','all-path provenance of stack locals/shared USER data','additional predecessors outside the bounded graph'],closed=False))
    print('USER32 direct caller edges',len(edges),flush=True)

if __name__=='__main__':{'contexts':context_audit,'search':search,'callers':callers}[sys.argv[1]]()
