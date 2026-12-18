"""Progressive actual-code windows and direct-CFG active-helper priority hints."""
from ssa_superopt_v34 import *
from arithmetic_lite_v23 import decode_lite
import bisect

def main():
    prior=json.loads((DEST/'candidates.json').read_text());cache=Lemmas();parsed={};results=json.loads((SSA/'actual-candidates.json').read_text()) if '--resume' in sys.argv and (SSA/'actual-candidates.json').exists() else [];dispositions=[]
    done={(r['module'],r['rva'],r['instruction_ceiling']) for r in results}
    raw_sources=json.loads((DEST/'expanded-frequency-profile.json').read_text())['targets'];hits={(r['module'],r['rva']):r['hits'] for r in raw_sources if r.get('frequency_eligible')}
    # The cold setup trace did not reach the I/O/graphics worker: its real
    # counts may prioritize a search but cannot be called that workload.
    active=[r for r in raw_sources if r['kind'].startswith(('helper-stub-xadd','helper-stub-cmpxchg','helper-original-xadd','helper-original-cmpxchg')) and r['hits'] and r.get('frequency_eligible')]
    selected=[r for r in prior if r['alternatives'] and r['module'] not in ['ntkrnlmp.exe','win32k.sys']]
    selected.sort(key=lambda r:(0 if r['module']=='gdi32.dll' and r['location']==0x16d32 else 1 if hits.get((r['module'],r['location']),0)>0 else 2,-hits.get((r['module'],r['location']),0),r['module'],r['location']))
    selected=selected[:12]
    for r in selected:
        module=r['module']
        if module not in parsed:
            data=(ROOT/'arithmetic-v23/source'/module).read_bytes();p,d,protected,reach=decode_lite(data);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|{e.address for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if not e.forwarder};pred=collections.defaultdict(set)
            for at,(size,mn,args) in d.ins.items():
                if mn=='call':
                    try:roots.add(int(args,16))
                    except ValueError:pass
                if mn not in ['jmp','ret','retf','iretd','iret','hlt','ud2','int3'] and at+size in d.ins:pred[at+size].add(at)
                if mn.startswith(('j','loop')):
                    try:
                        target=int(args,16)
                        if target in d.ins:pred[target].add(at)
                    except ValueError:pass
            parsed[module]=(d,protected,reach,roots,pred)
        d,protected,reach,roots,pred=parsed[module]
        def owners(at):
            found=set();todo=[at];seen=set()
            while todo and len(seen)<512:
                pc=todo.pop()
                if pc in seen:continue
                seen.add(pc)
                if pc in roots:found.add(pc);continue
                todo.extend(pred.get(pc,()))
            return found
        candidate_owners=owners(r['location']);shared=[]
        for h in active:
            if h['module']==module and h['rva'] in d:
                intersection=candidate_owners&owners(h['rva'])
                if intersection:shared.append(dict(helper_rva=h['rva'],kind=h['kind'],hits=h['hits'],known_CFG_roots=sorted(intersection)))
        body=b'';pc=r['location'];seq=[]
        for _ in range(32):
            if pc not in d or (pc!=r['location'] and pc in protected):break
            i=d[pc]
            try:pure(bytes(i.bytes))
            except (ValueError,z.Z3Exception):break
            seq.append(i);body+=bytes(i.bytes);pc+=i.size
        seen_programs=set()
        for ceiling in [8,16,32]:
            code=b''.join(bytes(i.bytes) for i in seq[:ceiling]);dispositions.append(dict(module=module,rva=r['location'],ceiling=ceiling,actual_instructions=min(ceiling,len(seq)),max_safe_pure_instructions=len(seq),duplicate_context=code in seen_programs))
            if code in seen_programs or len(instructions(code))<2:continue
            seen_programs.add(code);print('SSA actual',module,hex(r['location']),ceiling,len(instructions(code)),flush=True)
            if (module,r['location'],ceiling) in done:continue
            solved=synthesize_ssa(code,ceiling,cache);solved.update(module=module,rva=r['location'],source_sha256=r['source_sha256'],rooted_decode_evidence=all(i.address in reach for i in seq[:ceiling]),
                original_published_frequency=hits.get((module,r['location']),0),active_XADD_CMPXCHG_same_known_function=shared,CFG_ownership_is_priority_hint_only=True,references_certified=False,certified_free_bytes=0)
            results.append(solved);(SSA/'actual-candidates.json').write_text(json.dumps(results,indent=2)+'\n')
    (SSA/'window-dispositions.json').write_text(json.dumps(dict(dispositions=dispositions,initial_site_budget=12,all_window_limits_enabled=[8,16,32],never_crosses_unproved_memory_or_control_flow=True,active_helpers=active,
        workload_scope='Cold setup/boot prefix; pending expanded workload comparison',cache_hits=cache.hits,cache_misses=cache.misses,OS_integrations=0),indent=2)+'\n');print('Progressive actual SSA pass complete',len(results),flush=True)
if __name__=='__main__':main()
