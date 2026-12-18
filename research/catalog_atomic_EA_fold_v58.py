"""General address-fold schema plus exact bounded multi-module occurrences."""
from v58_common import *
from formal_guard_audit_v58 import prove
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from collections import Counter
import re,z3


def schema():
    before=e.State('AtomicEA58_generic');offset=z3.BitVec('AtomicEA58_saved_register_offset',32)
    site=z3.BitVec('AtomicEA58_original_site_RVA',32);ret=z3.BitVec('AtomicEA58_unchanged_CALL_return_PC',32)
    old=before.fork();new=before.fork();address=before.r['ebp']+offset
    value=e.load(before.memory,address,4)
    old.r['edi']=e.bv(0);old.r['eax']=value;old.r['edi']=old.arithmetic(old.r['edi'],old.r['eax'],'add')
    old.r['eax']=old.r['ebx']+site
    new.r['edi']=value;new.r['eax']=new.r['ebx']+site
    # MOV source's segment and address are matched by the concrete decoder below.
    pre=prove('AtomicEA58-generic-offset-site-base-register-memory',e.valid_flags(before),
        z3.Or(*[old.r[r]!=new.r[r]for r in e.REGS],old.memory!=new.memory,(old.flags^new.flags)&e.bv(~0x8d5)!=0))
    for state in [old,new]:
        for v in [e.bv(4),state.r['eax'],state.r['ebp'],state.r['edi'],ret]:state.push(v)
        state.push(state.r['ebp']);state.r['ebp']=state.r['esp']
        state.r['esp']=state.arithmetic(state.r['esp'],e.bv(160),'sub')
    post=prove('AtomicEA58-generic-full-argument-spills-and-helper-SUB',e.valid_flags(before),
        z3.Or(*[old.r[r]!=new.r[r]for r in e.REGS],old.flags!=new.flags,old.memory!=new.memory),timeout_ms=15000)
    assert pre['accepted']and post['accepted']
    return [pre,post]


def patch_rows(value):
    if isinstance(value,list):
        for v in value:yield from patch_rows(v)
    elif isinstance(value,dict):
        if 'rva'in value and'end_rva'in value and'replacement'in value:yield value
        for v in value.values():
            if isinstance(v,(dict,list)):yield from patch_rows(v)


def main():
    proofs=schema();md=Cs(CS_ARCH_X86,CS_MODE_32)
    inventory=read(PARENT/'context-zero20/import-consumers/inventory.json')
    paths={r['name']:ROOT/r['image']for r in inventory['importers']};paths['ntoskrnl.exe']=REF/'sources/ntoskrnl.exe'
    kernel=read(PARENT/'context-zero20/direct-caller-census.json');imports=read(PARENT/'context-zero20/import-consumers/caller-bindings.json')
    prefixes=[dict(module='ntoskrnl.exe',**r)for r in kernel['records']]
    prefixes += [dict(module=m['module'],**r)for m in imports['modules']for r in m['prefixes']]
    assert len(prefixes)==232
    frequency=read(OUT/'selection/inline-atomic-caller-priority-201535.json')
    by_return={(r['module'],r['helper_return_RVA']):r['observed_helper_entries']for r in frequency['rows']}
    images={n:pe(p.read_bytes())for n,p in paths.items()};rows=[];rejected=[]
    pattern=re.compile(b'\xbf\x00\x00\x00\x00\x8b\x45(.)\x01\xc7\x8d\x83(.{4})\x6a\x04',re.DOTALL)
    for prefix in prefixes:
        name=prefix['module'];raw=bytes.fromhex(prefix['prefix_bytes']);matches=list(pattern.finditer(raw))
        if not matches:continue
        assert len(matches)==1;match=matches[0];source=match.group();off=match.group(1)[0];fault=match.group(2)
        assert off in [0,4,8,16,20,24,28]
        replacement=bytes.fromhex('8bbc25')+struct.pack('<I',off)+bytes.fromhex('8d83')+fault+bytes.fromhex('6804000000')
        compact=bytes.fromhex('8b7d')+bytes([off])+bytes.fromhex('8d83')+fault+bytes.fromhex('6a04')
        assert len(source)==len(replacement)==18 and len(compact)==11
        # offset0 needs the one-byte displacement encoding used by this exact source;
        # the candidate keeps the same baseSS even when the offset is zero.
        start=prefix['prefix_RVA']+match.start();image=images[name]
        assert image.get_data(start,18)==source
        ops=list(md.disasm(replacement,start));assert [i.mnemonic for i in ops]==['mov','lea','push']
        assert ops[0].op_str=='edi, dword ptr [ebp'+(' + '+hex(off)if off else'')+']'
        relocs=[f.rva for b in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[])for f in b.entries if f.type and start<=f.rva<start+18]
        activation_path=ROOT/'boolean-v25/full'/(name+'.json')
        activation=[dict(rva=r['rva'],end_rva=r['end_rva'],kind=r.get('kind'))for r in patch_rows(read(activation_path))
            if r.get('module',name).lower()==name and r['rva']<start+18 and start<r['end_rva']]if activation_path.exists()else None
        ret=prefix['prefix_RVA']+len(raw);entry_count=by_return.get((name,ret),0)
        item=dict(module=name,window_RVA=start,bytes=18,original=source.hex(),same_size_replacement=replacement.hex(),
            compact_replacement=compact.hex(),saved_source_register_offset=off,original_fault_PC_RVA=struct.unpack('<I',fault)[0],
            helper_return_RVA=ret,observed_entries_in_201535_cohort=entry_count,
            not_observed_here_does_not_mean_unreachable=entry_count==0,relocations_in_window=relocs,
            existing_activation_overlap=activation,canonical_sha256=sha(paths[name]),
            potential_compact_body_bytes=7,actual_reusable_PE_bytes=0)
        if relocs or activation:rejected.append(item)
        else:rows.append(item)
    count=Counter();entries=Counter()
    for row in rows:count[row['module']]+=1;entries[row['module']]+=row['observed_entries_in_201535_cohort']
    emit('atomic-EA-fold/multi-module-schema-and-occurrences.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        generic_proofs=proofs,rows=rows,rejected_or_activation_conflicted=rejected,recognized_sites=len(rows),sites_by_module=dict(count),
        observed_entries_covered=sum(entries.values()),observed_entries_by_module=dict(entries),
        potential_compact_body_bytes=sum(r['potential_compact_body_bytes']for r in rows),actual_reusable_PE_bytes=0,
        baseline_known_prefixes=232,special_CAS_adapter_not_forced_into_this_schema=True,
        simple_address_schema_only_complex_scaled_ESP_or_displacement_cases_not_assumed_covered=True,
        existing_v25_activation_and_relocation_census_included=True,
        missing_activation_manifest_not_claimed_complete=True,
        generic_state_after_first_helper_SUB_proof_not_module_CPU_timing_certificate=True,
        same_size_variant_preserves_code_layout_CALL_and_return_spills=True,
        compact_variant_needs_code_layout_reference_and_private_stack_liveness_review=True,
        no_automatic_overwrite_of_existing_XCHG_loop_or_native_CPU_selection=True,
        no_native_OS_or_accepted_query_replay=True,no_PE_written_or_candidate_admitted=True))
    print('EA18 schema2new proofs;',len(rows),'recognized sites;',dict(count),';observed entries covered',sum(entries.values()),
        ';potential compact body bytes',7*len(rows),';actual reusablePE0',flush=True)


if __name__=='__main__':main()
