"""Per-module relaxed byte allocation for requested in-block atomic expansions."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter,defaultdict


def choose(items,capacity):
    dp={0:(0,())}
    for index,item in enumerate(items):
        previous=list(dp.items())
        for used,(value,chosen)in previous:
            cost=used+item['conservative_inline_copy_growth_bytes']
            if cost>capacity:continue
            proposed=value+item['observed_helper_entries'],chosen+(index,)
            old=dp.get(cost)
            if old is None or proposed[0]>old[0]or(proposed[0]==old[0]and len(proposed[1])<len(old[1])):dp[cost]=proposed
    used,(value,chosen)=max(dp.items(),key=lambda r:(r[1][0],-len(r[1][1]),-r[0]))
    return dict(capacity_bytes=capacity,used_bytes=used,observed_helper_entry_coverage=value,
        selected=[items[n]for n in chosen],not_a_timing_or_measured_branch_saving=True)


def main():
    ranking_path=OUT/'selection/inline-atomic-caller-priority-201535.json';rank=read(ranking_path)
    zero=read(OUT/'atomic-EA-fold/multi-module-schema-and-occurrences.json');extra=read(OUT/'atomic-EA-fold/general-displacement-supplement.json')
    flags=read(OUT/'atomic-FLAG-merge/bounded-occurrences-and-frequency.json')
    compact=zero['rows']+extra['new_nonzero_displacement_rows']+flags['rows'];budgets=Counter()
    for row in compact:budgets[row['module']]+=row['potential_compact_body_bytes']
    folder=PARENT/'context-domain-profile386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];resident=Resident.__new__(Resident);resident.data=ram.read_bytes()
    bases={r['module'].lower():r['base']for r in meta['loaded_kernel_modules']};md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    items=defaultdict(list);excluded=[];seen=set()
    for row in rank['rows']:
        module=row['module'];site=row['original_instruction_RVA']
        if site is None:excluded.append(dict(module=module,reason='Shared API adapter has no individual observed source-window counts'));continue
        manifest_path=ROOT/'kernel-386-v15'/(module+'.static.json');manifest=read(manifest_path)
        window=next(w for w in manifest['windows']if site in w['items'])
        if len(window['items'])!=1:excluded.append(dict(module=module,site=site,reason='Multiple operation window; no double counting or inferred per-window frequency'));continue
        key=module,window['start'];assert key not in seen;seen.add(key)
        source=bases[module]+window['start']
        try:instruction=next(md.disasm(resident.read(source,15),window['start'],count=1))
        except(ValueError,struct.error,StopIteration):excluded.append(dict(module=module,site=site,reason='Original source entry not hardware present in closed snapshot'));continue
        target=instruction.operands[0].imm if instruction.mnemonic=='jmp'and instruction.operands[0].type==2 else None
        lo=window['trampoline_rva'];hi=lo+window['trampoline_size']
        if target is None or not lo<=target<hi:
            excluded.append(dict(module=module,site=site,reason='Source entry is not a decoded direct JMP into the bound trampoline',bytes=instruction.bytes.hex(),asm=instruction.mnemonic+' '+instruction.op_str));continue
        compact_bytes=sum(c['potential_compact_body_bytes']for c in compact if c['module']==module and lo<=c['window_RVA']<hi)
        old_window_bytes=window['end']-window['start'];growth=window['trampoline_size']-compact_bytes-old_window_bytes
        assert growth>0
        items[module].append(dict(original_instruction_RVA=site,source_window_RVA=window['start'],source_window_end_RVA=window['end'],
            original_window_bytes=old_window_bytes,resident_source_JMP=instruction.bytes.hex(),selected_target_RVA=target,
            trampoline_RVA=lo,current_trampoline_bytes=window['trampoline_size'],compact_EA_and_FLAGS_body_bytes=compact_bytes,
            conservative_inline_copy_growth_bytes=growth,observed_helper_entries=row['observed_helper_entries'],
            required_retention='Copy all existing CPU routes, native bytes, preflight and operation logic; relocation/layout correctness still necessary.',
            old_trampoline_reclamation_not_credited=True))
    output=[]
    for module in sorted(set(budgets)|set(items)):
        capacity=budgets[module];candidates=items[module]
        scenarios=[choose(candidates,b)for b in sorted({0,capacity//4,capacity//2,capacity})]
        assert scenarios[0]['used_bytes']==scenarios[0]['observed_helper_entry_coverage']==0
        output.append(dict(module=module,potential_compact_body_budget_bytes=capacity,actual_certified_reusable_PE_budget_bytes=0,
            observed_candidate_windows=len(candidates),conditional_sensitivity=scenarios))
    emit('selection/inline-EA-FLAGS-per-module-byte-allocation-relaxation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        method='Exact0/1 dynamic programming with newly proved EA+FLAGS compaction, conservative duplicated inline-copy growth, separately within each PE module. No old timing or SMT replay.',
        objective='Maximize covered observed helper entries from one sealed cohort; no cycle coefficient or global frequency invented.',
        modules=output,excluded=excluded,source_ranking_sha256=sha(ranking_path),RAM_sha256=sha(ram),
        body_budgets_are_potential_not_actual_recovered_space=True,
        do_not_move_kernel_bytes_to_a_driver_or_pool_unrelated_modules=True,
        old_trampoline_bytes_not_double_credited_as_compact_space=True,
        relocation_metadata_alignment_contiguity_and_reference_costs_not_yet_solved=True,
        relaxed_feasibility_is_not_actual_placement_feasibility=True,
        zero_actual_space_means_no_actual_inline_candidate_selected=True,
        full_reference_closure_may_allow_reclaiming_old_stubs_but_is_not_assumed_here=True,
        no_patched_PE_or_CPU_OS_or_accepted_query_replay=True,no_admission=True))
    for m in output:
        best=m['conditional_sensitivity'][-1]
        print(m['module'],'potential body budget',m['potential_compact_body_budget_bytes'],'relaxed selected',len(best['selected']),
            'covered observed helper entries',best['observed_helper_entry_coverage'],'actualPEbudget0',flush=True)


if __name__=='__main__':main()
