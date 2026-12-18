"""Aggregate measured windows, caller witnesses and bounded observation evidence."""
from superopt_v37 import *
from pathlib import Path
import statistics
import os
TAG=os.environ.get('NT4_DIRECTED37_TAG','');assert TAG in ['', '-r2']
def artifact(name):return OUT/(name+TAG+'.json')

def timing():
    boots=[json.loads((OUT/('NTVDM-3298-timing'+suffix+'.json')).read_text()) for suffix in ['', '-rep2']];rows=[]
    assert all(d['passed'] and d['seed_count']==3 and d['samples']==120 for d in boots)
    for cpu in sorted({r['CPU'] for r in boots[0]['results']}):
        cases=[r for b in boots for r in b['results'] if r['CPU']==cpu];assert len(cases)==6
        # Need more than three PIT ticks of nonoverlap in both complete boots.
        reproducible=all(min(r['old_ticks'])-max(r['new_ticks'])>=3 for r in cases)
        rows.append(dict(CPU=cpu,seed_register='ESI',seeds=sorted({r['ESI_seed'] for r in cases}),cycles_saved_low=min(r['savings_low'] for r in cases),cycles_saved_high=max(r['savings_high'] for r in cases),median_saved_cycles=statistics.median(r['cycles_saved'] for r in cases),reproducible_benefit=reproducible,windows_original_and_new_bytes=6,retain_original=not reproducible,production_approved=False))
    atomic_json(OUT/'timing-comparison.json',dict(passed=True,independent_boots=2,samples=240,rows=rows,instrumentation_attempts_with_no_private_desktop_excluded=True,Windows_gain_measured=False,physical_hardware_measured=False))
    print('3298 complete-window comparison',rows,flush=True)

def caller_witnesses():
    raw=(OUT/'loaded-payloads/user32.dll').read_bytes();pe,d,protected,reach=decode_lite(raw);old=json.loads((OUT/'USER32-callers-CFG.json').read_text());roots={e['nearest_root'] for e in old['caller_edges']}|{old['entry']};graphs={};edges=[]
    for root in sorted(roots):
        todo=[root];pred={root:None};seen=set();calls=[];unresolved=[]
        while todo and len(seen)<6000:
            pc=todo.pop()
            if pc in seen:continue
            seen.add(pc)
            if pc not in d or pc not in reach:unresolved.append(dict(rva=pc,reason='no rooted instruction'));continue
            i=d[pc];succ=[]
            if i.mnemonic=='call':
                if i.operands[0].type==2:calls.append((pc,i.operands[0].imm))
                else:unresolved.append(dict(rva=pc,reason='indirect call; ABI fallthrough assumed for graph discovery'))
            if i.mnemonic.startswith('ret'):continue
            if i.mnemonic.startswith(('j','loop')):
                if i.operands[0].type==2:succ.append(i.operands[0].imm)
                else:unresolved.append(dict(rva=pc,reason='unresolved indirect branch'))
            if i.mnemonic!='jmp':succ.append(pc+i.size)
            for nxt in succ:
                if nxt not in pred:pred[nxt]=pc;todo.append(nxt)
        relevant=[]
        for site,target in calls:
            if target not in roots:continue
            witness=[];at=site
            while at is not None:witness.append(at);at=pred[at]
            relevant.append(dict(call_rva=site,target=target,path=list(reversed(witness)),meaning='syntactic CFG witness; branch feasibility not asserted'))
            edges.append(dict(root=root,call_rva=site,target=target))
        graphs[root]=dict(root=root,visited=len(seen),direct_caller_witnesses=relevant,unresolved=unresolved,budget_remaining_nodes=len(todo),exclusive_ownership_claimed=False)
    # Explicit branch operands, not an assumption that any MessageBox call hits.
    atom=STORE.publish(json.dumps(graphs,sort_keys=True).encode())
    atomic_json(OUT/'USER32-caller-witnesses.json',dict(source_sha256=core.sha(raw),graphs=list(graphs.values()),edges=edges,immutable_graph=atom,gate=dict(rva=0x222ec,relation='signed ECX > signed EDI',EDI_definitions=[0x221d9,0x221e6],EDI_expression='[EBP-0xA0]-[EBP-0xA8]',entered_block_changes_EDI_to='[EBP-0xA4]-[EBP-0xAC]',likely_meaning='height overflow gate; width-derived arithmetic after entry',all_path_provenance_closed=False),certification_closed=False))

def observations():
    profile=json.loads(artifact('frequency-profile').read_text());report=json.loads(Path(profile['source_report']).read_text());coverage=json.loads(artifact('observer-coverage').read_text());cal=json.loads((OUT/'observer-calibration/result.json').read_text());exe=OUT/'observer/86Box.exe'
    assert cal['passed'] and cal['exe_sha256']==core.sha(exe.read_bytes())==report['exe_sha256']
    assert profile['workload_completed'] and profile['setup_precedes_launch'] and report['private_desktop_never_activated']
    chunks=[];events=[]
    for file in OUT.glob('observer-sites'+TAG+'.txt.obs.*.jsonl'):
        complete=[]
        for line in file.read_text().splitlines():
            try:r=json.loads(line)
            except ValueError:continue
            if r.get('epoch')==r.get('end_epoch'):complete.append(r)
        if complete:chunks.append(dict(path=str(file),sha256=core.sha(file.read_bytes()),last=complete[-1]));events.extend(complete[-1]['events'])
    workload_cr3=report.get('expanded_workload',{}).get('CR3');gate_pc=next(t['pc'] for t in profile['targets'] if t['module']=='user32.dll' and t['rva']==0x222ec);window_pc=gate_pc+0x10
    signed=lambda x:x-(1<<32) if x&(1<<31) else x
    cases=[]
    for cookie in range(12):
        groups=[e for e in events if e[5]==3 and e[7]==cookie and e[1]==workload_cr3]
        gates=[dict(ECX=e[2],EDI=e[3],signed_enters=signed(e[2])>signed(e[3]),hits=e[8],aborted=e[6]) for e in groups if e[0]==gate_pc]
        entries=sum(e[8] for e in groups if e[0]==window_pc and not e[6]);expected=sum(g['hits'] for g in gates if g['signed_enters'] and not g['aborted'])
        cases.append(dict(case=cookie,text_length=[12,512,1536,3072][cookie%4],explicit_line_every=8,workarea_group=['original','320x160','320x80'][cookie//4],gates=gates,entries=entries,gate_enter_count=expected,counts_agree=entries==expected))
    copies=[e for e in events if e[5]!=3]
    flags={key:sum(c['last'][key] for c in chunks) for key in ['checks','mismatch','unreadable','overflow','unresolved_wrap']}
    arithmetic=[t for t in profile['targets'] if t['module']=='user32.dll' and t['rva']==0x222fc]
    full_attested=next((t['hits'] for t in arithmetic if t['kind']=='arithmetic-window-runtime' and t['frequency_eligible']),None)
    atomic_json(artifact('dynamic-observations'),dict(passed=bool(chunks) and all(c['counts_agree'] for c in cases),sources=chunks,workload_CR3=workload_cr3,branch_cases=cases,full_window_attested_hits=full_attested,instruction_only_entries=TAG=='',USER32_window_variants=arithmetic,read_copy_overlap_events=copies,statistics=flags,configured_sites=sum(m['configured_read_or_copy_sites'] for m in coverage['modules']),complete_published_prefix_only=True,code_read_closure=False,unresolved_references_block_certification=True,blockers=coverage['blockers'],zero_events_do_not_certify_absence=True,calibration_sha256=cal['exe_sha256']))
    print('Directed gate entries',[(r['case'],r['entries']) for r in cases], 'read/copy events',len(copies),flush=True)

if __name__=='__main__':{'timing':timing,'callers':caller_witnesses,'observations':observations}[sys.argv[1]]()
