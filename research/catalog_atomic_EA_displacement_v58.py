"""Widen the EA schema to nonzero displacements, without replaying old queries."""
from v58_common import *
from formal_guard_audit_v58 import prove
from catalog_atomic_EA_fold_v58 import patch_rows
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import z3,re


def main():
    state=e.State('AtomicEAD58_generic');offset=z3.BitVec('AtomicEAD58_saved_offset',32)
    displacement=z3.BitVec('AtomicEAD58_original_EA_displacement',32);site=z3.BitVec('AtomicEAD58_fault_site_RVA',32)
    ret=z3.BitVec('AtomicEAD58_unchanged_return_PC',32);value=e.load(state.memory,state.r['ebp']+offset,4)
    old=state.fork();new=state.fork();old.r['edi']=displacement;old.r['eax']=value
    old.r['edi']=old.arithmetic(old.r['edi'],old.r['eax'],'add');old.r['eax']=old.r['ebx']+site
    new.r['edi']=value+displacement;new.r['eax']=new.r['ebx']+site
    first=prove('AtomicEAD58-arbitrary-displacement-saved-offset-site-base',e.valid_flags(state),
        z3.Or(*[old.r[r]!=new.r[r]for r in e.REGS],old.memory!=new.memory,(old.flags^new.flags)&e.bv(~0x8d5)!=0))
    for s in [old,new]:
        for v in [e.bv(4),s.r['eax'],s.r['ebp'],s.r['edi'],ret]:s.push(v)
        s.push(s.r['ebp']);s.r['ebp']=s.r['esp'];s.r['esp']=s.arithmetic(s.r['esp'],e.bv(160),'sub')
    second=prove('AtomicEAD58-arbitrary-displacement-arguments-spills-helper-SUB',e.valid_flags(state),
        z3.Or(*[old.r[r]!=new.r[r]for r in e.REGS],old.flags!=new.flags,old.memory!=new.memory),timeout_ms=15000)
    assert first['accepted']and second['accepted']
    priorpath=OUT/'atomic-EA-fold/multi-module-schema-and-occurrences.json';prior=read(priorpath)
    oldkeys={(r['module'],r['window_RVA'])for r in prior['rows']}
    inventory=read(PARENT/'context-zero20/import-consumers/inventory.json');paths={r['name']:ROOT/r['image']for r in inventory['importers']}
    paths['ntoskrnl.exe']=REF/'sources/ntoskrnl.exe'
    kernel=read(PARENT/'context-zero20/direct-caller-census.json');imported=read(PARENT/'context-zero20/import-consumers/caller-bindings.json')
    prefixes=[dict(module='ntoskrnl.exe',**r)for r in kernel['records']]+[dict(module=m['module'],**r)for m in imported['modules']for r in m['prefixes']]
    counts={(r['module'],r['helper_return_RVA']):r['observed_helper_entries']for r in read(OUT/'selection/inline-atomic-caller-priority-201535.json')['rows']}
    md=Cs(CS_ARCH_X86,CS_MODE_32);rows=[];unsupported=[]
    pattern=re.compile(b'\xbf(.{4})\x8b\x45(.)\x01\xc7\x8d\x83(.{4})\x6a\x04',re.DOTALL)
    for p in prefixes:
        raw=bytes.fromhex(p['prefix_bytes'])
        for m in pattern.finditer(raw):
            d=int.from_bytes(m.group(1),'little',signed=True)
            if d==0:continue
            name=p['module'];start=p['prefix_RVA']+m.start();assert(name,start)not in oldkeys
            if not -128<=d<=127:unsupported.append(dict(module=name,window_RVA=start,displacement=d));continue
            off=m.group(2)[0];fault=m.group(3);image=pe(paths[name].read_bytes());assert image.get_data(start,18)==m.group()
            replacement=bytes.fromhex('8bbc25')+struct.pack('<I',off)+bytes.fromhex('8d7f')+bytes([d&255])+bytes.fromhex('8d83')+fault+bytes.fromhex('6a04')
            compact=bytes.fromhex('8b7d')+bytes([off])+bytes.fromhex('8d7f')+bytes([d&255])+bytes.fromhex('8d83')+fault+bytes.fromhex('6a04')
            assert len(replacement)==18 and len(compact)==14
            ops=list(md.disasm(replacement,start));assert [i.mnemonic for i in ops]==['mov','lea','lea','push']
            assert ops[0].op_str=='edi, dword ptr [ebp'+(' + '+hex(off)if off else'')+']'
            reloc=[f.rva for b in getattr(image,'DIRECTORY_ENTRY_BASERELOC',[])for f in b.entries if f.type and start<=f.rva<start+18]
            assert not reloc
            ap=ROOT/'boolean-v25/full'/(name+'.json')
            overlap=[dict(rva=r['rva'],end_rva=r['end_rva'],kind=r.get('kind'))for r in patch_rows(read(ap))
                if r.get('module',name).lower()==name and r['rva']<start+18 and start<r['end_rva']]if ap.exists()else None
            assert not overlap
            retRVA=p['prefix_RVA']+len(raw)
            rows.append(dict(module=name,window_RVA=start,bytes=18,original=m.group().hex(),same_size_replacement=replacement.hex(),
                compact_replacement=compact.hex(),signed_EA_displacement=d,saved_source_register_offset=off,
                observed_entries_in_201535_cohort=counts.get((name,retRVA),0),relocations_in_window=reloc,
                existing_activation_overlap=overlap,canonical_sha256=sha(paths[name]),potential_compact_body_bytes=4,actual_reusable_PE_bytes=0))
    assert not oldkeys&{(r['module'],r['window_RVA'])for r in rows}
    combined=prior['rows']+rows;covered=sum(r['observed_entries_in_201535_cohort']for r in combined)
    emit('atomic-EA-fold/general-displacement-supplement.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        new_generic_proofs=[first,second],reused_zero_displacement_catalog_sha256=sha(priorpath),new_nonzero_displacement_rows=rows,
        unsupported_large_displacement_rows=unsupported,combined_recognized_sites=len(combined),combined_observed_entries=covered,
        combined_observed_fraction=covered/201535,combined_potential_compact_body_bytes=sum(r['potential_compact_body_bytes']for r in combined),
        actual_reusable_PE_bytes=0,earlier_query_or_CPU_tests_not_replayed=True,
        one_MOV_plus_LEA_replaces_immediate_MOV_load_ADD=True,source_default_SS_and_ordered_data_accesses_preserved=True,
        normal_full_state_after_helper_SUB_composition=True,nonzero_displacement_timing_unknown=True,
        no_patched_kernel_driver_PE_or_admission=True))
    print('General EA displacement2new proofs;additional sites',len(rows),'combined',len(combined),';observed entries',covered,
        ';potential compact body bytes',sum(r['potential_compact_body_bytes']for r in combined),';actualPE0',flush=True)


if __name__=='__main__':main()
