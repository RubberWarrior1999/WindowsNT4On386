"""Prioritize actual Windows workload counters; do not invent hot hardware sites."""
from progressive_affine_v34 import *
from arithmetic_lite_v23 import decode_lite

def main():
    frequency=json.loads((DEST/'expanded-frequency-profile-r3.json').read_text());all_targets=frequency['targets'];queue=[]
    for module in ['gdi32.dll','up-win32k.sys','ntfs.sys','vga.dll','vga.sys','videoprt.sys']:
        eligible=[t for t in all_targets if t['module']==module and t['kind']=='window-entry' and t.get('frequency_eligible')]
        eligible.sort(key=lambda t:(-t['hits'],t['rva']))
        chosen=eligible[:3] if any(t['hits'] for t in eligible) else eligible[:1]
        if module=='gdi32.dll':
            poly=next(t for t in eligible if t['rva']==0x16d32)
            if poly not in chosen:chosen.append(poly)
        queue+=chosen
    outfile=SSA/'hot-candidates.json';results=json.loads(outfile.read_text()) if outfile.exists() else [];done={(r['module'],r['rva']) for r in results}
    cache=Lemmas();parsed={}
    for target in queue:
        module,at=target['module'],target['rva']
        if (module,at) in done:continue
        print('Hot SSA',module,hex(at),'verified hits',target['hits'],flush=True)
        file=ROOT/'maxperf-v30/revision2/profile386/full'/module;raw=file.read_bytes();digest=core.sha(raw)
        assert digest==target['source_sha256']
        if module not in parsed:parsed[module]=decode_lite(raw)
        p,d,protected,reach=parsed[module];assert p.get_data(at,len(bytes.fromhex(target['expected']))).hex()==target['expected']
        seq=[];pc=at
        for n in range(32):
            if pc not in d or (pc!=at and pc in protected):break
            i=d[pc]
            try:pure(bytes(i.bytes))
            except (ValueError,z.Z3Exception):break
            seq.append(i);pc+=i.size
        row=dict(module=module,rva=at,source_sha256=digest,frequency=target['hits'],frequency_status=target['status'],profile_record=target,rooted_decode_evidence=bool(seq) and all(i.address in reach for i in seq),
                 original_full_window_verified=True,stages=[],references_certified=False,certified_free_bytes=0,production_installed=False)
        if len(seq)<2:row['held_reason']='fewer than two pure instructions before memory/control/shared-entry fence'
        elif not row['rooted_decode_evidence']:row['held_reason']='not demonstrated reachable by rooted decode'
        else:
            seen=set()
            for ceiling in [8,16,32]:
                old=b''.join(bytes(i.bytes) for i in seq[:ceiling]);ss=None
                if old not in seen:ss=synthesize_ssa(old,ceiling,cache)
                seen.add(old)
                extra=refine(old,ceiling,cache)
                row['stages'].append(dict(instruction_ceiling=ceiling,actual_instructions=min(ceiling,len(seq)),old=old.hex(),SSA=ss,modular_continuation=extra))
        results.append(row);outfile.write_text(json.dumps(results,indent=2)+'\n')
    (SSA/'hot-workload-coverage.json').write_text(json.dumps(dict(queue=queue,completed_sites=len(results),scope='One successful NTFS + drawing/text/bitmap/hidden-window workload; counts are window entries, not execution time.',
        CPU='am386-dx40',windows_instruction_ceilings=[8,16,32],persistent_node_cursors=True,persistent_proof_cache=True,unknown_never_accepted=True,
        VGA_SYS_and_VIDEOPRT='Loaded; zero executions at watched sites. No hotness inferred.',OS_integrations=0),indent=2)+'\n')
    print('Hot workload SSA complete',len(results),flush=True)
if __name__=='__main__':main()
