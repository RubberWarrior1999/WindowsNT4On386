"""Bind one sealed caller cohort to actual candidate sites for future inlining."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter,defaultdict


def main():
    resolution_path=PARENT/'context-domain-profile386-r1-caller-resolution.json';resolution=read(resolution_path)
    folder=PARENT/'context-domain-profile386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];resident=Resident.__new__(Resident);resident.data=ram.read_bytes()
    bases={r['module'].lower():r['base']for r in meta['loaded_kernel_modules']}
    md=Cs(CS_ARCH_X86,CS_MODE_32);sources={};bindings={}
    kernel_path=PARENT/'context-zero20/direct-caller-census.json';kernel=read(kernel_path)
    for r in kernel['records']:
        historical=r.get('historical_codegen',{})
        bindings[('ntoskrnl.exe',r['call_RVA']+5)]=dict(prefix_RVA=r['prefix_RVA'],prefix_bytes=r['prefix_bytes'],
            operation=historical.get('operation'),original_instruction_RVA=historical.get('original_site'),
            source_binding=str(kernel_path.relative_to(ROOT)))
    imported_path=PARENT/'context-zero20/import-consumers/caller-bindings.json';imported=read(imported_path)
    for module in imported['modules']:
        for r in module['prefixes']:
            raw=bytes.fromhex(r['prefix_bytes']);end=r['prefix_RVA']+len(raw)
            bindings[(module['module'],end)]=dict(prefix_RVA=r['prefix_RVA'],prefix_bytes=r['prefix_bytes'],operation=r['operation'],
                original_instruction_RVA=r['original_instruction_RVA'],source_binding=str(imported_path.relative_to(ROOT)),canonical_sha256=module['canonical_sha256'])
    special_key=('win32k.sys',resolution['prefix_start']+len(bytes.fromhex(resolution['prefix_bytes']))-bases['win32k.sys'])
    assert special_key not in bindings
    bindings[special_key]=dict(prefix_RVA=resolution['prefix_start']-bases['win32k.sys'],prefix_bytes=resolution['prefix_bytes'],
        operation='CAS imported scalar adapter',original_instruction_RVA=None,source_binding=str(resolution_path.relative_to(ROOT)))
    count=Counter();byphase=defaultdict(Counter)
    for row in resolution['resolved_caller_rows']:
        key=row['module'],row['return_PC']-bases[row['module']]
        assert key in bindings,key;count[key]+=row['observed_entries'];byphase[key][row['phase']]+=row['observed_entries']
    rows=[];totals=Counter();memory_calls=Counter();unknown=[]
    for (module,ret),entries in count.most_common():
        binding=bindings[(module,ret)];path=REF/'sources'/module;assert path.exists()
        image=pe(path.read_bytes());raw=bytes.fromhex(binding['prefix_bytes']);start=binding['prefix_RVA']
        assert image.get_data(start,len(raw))==raw==resident.read(bases[module]+start,len(raw))
        if binding.get('canonical_sha256'):assert sha(path)==binding['canonical_sha256']
        source=ROOT/'kernel-386-v15'/(module+'.static.json');manifest=read(source)
        original_site=binding['original_instruction_RVA'];op=binding['operation'];native=None
        if original_site is not None:
            record=next(o for o in manifest['operations']if o['rva']==original_site)
            assert record['operation']==op
            nativePC=record['native_rva'];ins=next(md.disasm(image.get_data(nativePC,15),nativePC,count=1))
            assert ins.mnemonic.removeprefix('lock ')==op,(module,hex(original_site),ins.mnemonic)
            assert image.get_data(nativePC,ins.size)==resident.read(bases[module]+nativePC,ins.size)
            native=dict(RVA=nativePC,bytes=ins.bytes.hex(),asm=ins.mnemonic+' '+ins.op_str,
                stock_instruction_at_preserved_native_branch_not_executed_on386=True)
            selected=record.get('optimization','original generated software '+op)
            if selected=='xchg_exchange_loop':
                pc=record['compat_xchg_rva'];selected_ins=next(md.disasm(image.get_data(pc,15),pc,count=1))
                assert selected_ins.mnemonic=='xchg'and'['in selected_ins.op_str
                assert bytes(selected_ins.bytes)==resident.read(bases[module]+pc,selected_ins.size)
                native['selected_software_commit']=dict(RVA=pc,bytes=selected_ins.bytes.hex(),asm=selected_ins.mnemonic+' '+selected_ins.op_str)
            native['selected_fallback_kind']=selected
            native['existing_optimized_fallback_must_not_be_reverted']=True
            assert op in ['xadd','cmpxchg']
            memory_calls[op]+=entries
        else:
            # The PC attributed to this shared adapter covers several API callers.
            # Bind its referenced original IAT name; never invent per-callsite counts.
            slot=0x112338
            imported_name=next(i.name.decode()for d in image.DIRECTORY_ENTRY_IMPORT for i in d.imports
                if i.address-image.OPTIONAL_HEADER.ImageBase==slot)
            assert imported_name=='InterlockedCompareExchange'
            native=dict(adapter_reference_IAT_RVA=slot,adapter_reference_import=imported_name,
                individual_API_caller_counts_not_observed=True)
        totals[module]+=entries
        row=dict(module=module,helper_return_RVA=ret,observed_helper_entries=entries,entries_by_phase=dict(byphase[(module,ret)]),
            operation=op,original_instruction_RVA=original_site,current_prefix_RVA=start,current_prefix_bytes=len(raw),
            prefix_sha256=hashlib.sha256(raw).hexdigest(),current_prefix_disk_RAM_equal=True,native_binding=native,
            body_and_relayout_cost_not_yet_proved=True,actual_free_PE_bytes=0,
            no_instruction_presence_treated_as_dynamic_native_execution=True)
        rows.append(row);sources[module]=dict(canonical_path=str(path.relative_to(ROOT)),canonical_sha256=sha(path),
            historical_codegen_path=str(source.relative_to(ROOT)),historical_codegen_sha256=sha(source),
            historical_whole_image_identity_not_assumed=True)
    assert sum(count.values())==201535 and dict(totals)==resolution['dynamic_entries_by_module']
    cumulative=0
    for row in rows:
        cumulative+=row['observed_helper_entries'];row['cumulative_observed_fraction']=cumulative/201535
    emit('selection/inline-atomic-caller-priority-201535.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        cohort='v57 context-domain-profile386-r1 ONLY',source_resolution_sha256=sha(resolution_path),RAM_sha256=sha(ram),
        observed_helper_entries=201535,entries_are_calls_not_completed_operations=True,rows=rows,module_totals=dict(totals),
        known_original_opcode_site_entry_totals=dict(memory_calls),source_opcode_totals_are_not_native_opcode_execution_counts=True,modules=list(sources.values()),
        preference='When certified space exists, first evaluate in-block386-equivalent expansions and bounded block/function reorganization at highest observed-frequency CMPXCHG/XADD sites.',
        first_5_sites_observed_fraction=rows[4]['cumulative_observed_fraction'],first_10_sites_observed_fraction=rows[9]['cumulative_observed_fraction'],
        allocation_and_relayout_requirements=['Certified persistent executable ownership of each reused byte range.',
            'Preserve all incoming branches, exports, relocations, IAT bindings, exception and stack metadata.',
            'Recompute actual effective addresses before scratch-register changes, including ESP and register aliases.',
            'Keep page/write-permission preflight and UP/CPU conditions wherever required; space alone does not discharge them.',
            'Preserve defined arithmetic FLAGS and all required registers, including failure paths.',
            'Keep original atomicity/interrupt/synchronization and supported recovery guarantees.',
            'Measure dispatch/branch reductions separately from code-fetch, cache/alignment and cold-path costs.'],
        no_201497_or_v55_frequency_merge=True,no_removed_zero_hit_prefixes_or_cold_mismatch_savings=True,
        no_cycles_saved_assigned_without_measurement=True,no_PE_bytes_recovered_or_kernel_driver_patched=True,
        no_CPU_OS_or_accepted_query_replay=True,no_admission=True))
    print('Inline priority bound:',len(rows),'distinct observed caller sites;',dict(totals),';opcode entries',dict(memory_calls),flush=True)
    print('Top5',rows[4]['cumulative_observed_fraction'],'Top10',rows[9]['cumulative_observed_fraction'],flush=True)
    for r in rows[:8]:print(r['module'],hex(r['original_instruction_RVA'])if r['original_instruction_RVA']is not None else'shared-CAS-adapter',r['operation'],r['observed_helper_entries'])


if __name__=='__main__':main()
