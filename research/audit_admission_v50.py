"""Independent arithmetic admission triage; endpoint success never closes observers."""
from formal_guard_v50 import *
from audit_increment_v17 import Flow
from capstone import Cs,CS_ARCH_X86,CS_MODE_32


def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    rows=[]
    for n,case in enumerate(read(OUT/'multiply-window-proofs.json')['rows']):
        path=REF/'consumer-images'/case['module'];raw=path.read_bytes();image=pe(raw)
        assert sha(path)==case['image_sha256']
        at=case['rva'];old=bytes.fromhex(case['old']);new=bytes.fromhex(case['new'])
        flow=Flow(image)
        old_ins=list(md.disasm(old,at));new_ins=list(md.disasm(new,at))
        overlap=[x for x in flow.fixes if x<at+len(old) and at<x+4]
        interior=[dict(source=a,target=b,also_candidate_boundary=b in {i.address for i in new_ins})
                  for a,b in flow.edges if at<b<at+len(old)]
        pointers=[dict(source=a,target=b,also_candidate_boundary=b in {i.address for i in new_ins})
                  for a,b in flow.pointers.items()if at<b<at+len(old)]
        assert not overlap
        patched=bytearray(raw);offset=image.get_offset_from_rva(at);patched[offset:offset+len(new)]=new
        checksum=image.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
        struct.pack_into('<I',patched,checksum,0)
        struct.pack_into('<I',patched,checksum,pe(bytes(patched)).generate_checksum())
        original_fixes=sorted(flow.fixes)
        bases=[]
        for delta in [0,0x10000,-0x10000,0x130000,-0x130000,0x2000000,-0x2000000]:
            p=pe(bytes(patched));p.relocate_image(p.OPTIONAL_HEADER.ImageBase+delta)
            mapped=p.get_memory_mapped_image()
            assert mapped[at:at+len(new)]==new
            assert sorted(e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3)==original_fixes
            bases.append(dict(delta=delta,target_bytes_preserved=True))
        # A real observer counterexample is separate from endpoint equivalence.
        # Equal-size windows may still have different first instruction lengths.
        if old_ins[0].size!=new_ins[0].size:
            witness=prove('arithmetic-single-step-PC-'+str(n),z3.BoolVal(True),
                          z3.BitVecVal(at+old_ins[0].size,32)!=z3.BitVecVal(at+new_ins[0].size,32))
            reason='First single-step PC differs because instruction boundaries differ.'
        else:
            # These two source windows start with IMUL; the native LEA leaves
            # entry CF/OF unchanged even when the multiplication overflows.
            assert old_ins[0].mnemonic=='imul' and new_ins[0].mnemonic=='lea'
            width=old_ins[0].operands[0].size*8
            x=z3.BitVec('observer_multiplicand_'+str(n),width)
            input_cf=z3.Bool('observer_entry_CF_'+str(n))
            multiplier=z3.BitVecVal(old_ins[0].operands[-1].imm,width)
            full=z3.SignExt(width,x)*z3.SignExt(width,multiplier)
            overflow=full!=z3.SignExt(width,z3.Extract(width-1,0,full))
            witness=prove('arithmetic-single-step-flags-'+str(n),z3.BoolVal(True),overflow!=input_cf)
            reason='After the first instruction IMUL-defined CF/OF may differ from LEA-preserved flags.'
        assert witness['status']=='COUNTEREXAMPLE'
        rows.append(dict(module=case['module'],rva=at,source_sha256=sha(path),
             normal_window_proof=case['proof'],overlapping_relocations=overlap,
             direct_interior_references=interior,relocated_interior_pointers=pointers,
             same_window_length=True,seven_structural_base_checks=bases,
             hypothetical_patched_sha256=hashlib.sha256(patched).hexdigest(),
             compact_patch_recipe=dict(offset=offset,old=old.hex(),new=new.hex(),checksum_recomputed=True),
             patched_DLL_written=False,observer_counterexample=witness,observer_reason=reason,
             all_computed_entries_code_reads_and_async_contexts_closed=False,
             full_admission=False,private_system_integration=False,
             stability_hour_not_transferred=True))
    emit('arithmetic-admission.json',dict(rows=rows,certified_system_candidates=0,
         reason='Normal equivalence and relocation checks pass; strict observer/async/debug obligations have concrete counterexamples or remain open.',
         alternative_investigated_independently_of_generic_Interlocked=True,
         only_compact_patch_recipes_saved=True,ISO_generated=False))
    print('Arithmetic admission:',len(rows),'source-specific windows, 28 structural base checks; no full observer certificate')


if __name__=='__main__':main()
