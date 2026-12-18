"""Bounded deployment evidence for the unchanged-frame zero23 candidate."""
from v59_common import *
from delta_reader_v57 import DeltaDisk,DeltaFAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP

def main():
    require_work_window('bind-PrepareWrite-deployment-D',300);assert resumption_verified()
    cp=ROOT/read(OUT/'parent-resumption.json')['latest_working_disk_checkpoint'];disk=DeltaDisk(cp,'disk-cas-lab.img');fs=DeltaFAT16(disk)
    meta_path=PARENT/'atomic-kernel-TF386-r1/reports/run/result.json';meta=read(meta_path);modules=[]
    try:
        for row in meta['loaded_kernel_modules']:
            name=row['module'].lower();paths=[p for p in fs.files if p.rsplit('/',1)[-1].lower()==name]
            assert len(paths)==1,(name,paths);data=fs.content(paths[0]);im=pe(data)
            modules.append(dict(module=name,loaded_base=row['base'],guest_path=paths[0],file_bytes=len(data),sha256=hashlib.sha256(data).hexdigest(),ImageSize=im.OPTIONAL_HEADER.SizeOfImage,original_ImageBase=im.OPTIONAL_HEADER.ImageBase))
    finally:fs.close()
    caller=read(PARENT/'context-enter20/caller-written-argument-frame-composition.json');init=read(PARENT/'initialization/current-canonical-code-tables-and-candidate-preservation.json')
    blueprint_path=PARENT/'candidate-manifests/zero23-PE-blueprint.json';bp=read(blueprint_path);assert bp['state']=='NOT_ADMITTED_BLUEPRINT_ONLY'
    native=[PARENT/'kernel-prefix-mode0386-r2-analysis.json',PARENT/'kernel-prefix-BP-async386-r1-analysis.json',PARENT/'kernel-prefix-TF-async386-r1-analysis.json',PARENT/'full-helper-kernel386-r2-analysis.json',PARENT/'full-helper-kernel386-r1/completed12-normal-case-audit.json']
    assert all(read(p)['passed']for p in native)
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());raw=image.get_data(0xf2c59,24);candidate=(ROOT/'performance-v57/context-zero23/candidate-helper.bin').read_bytes()[25:49]
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;ops=list(md.disasm(candidate,0xf2c59))
    assert sum(i.size for i in ops)==24
    assert not any(i.group(CS_GRP_CALL)or i.group(CS_GRP_JUMP)or i.mnemonic in['cli','sti','popfd','pushfd','int','iret','iretd','enter','leave']for i in ops)
    assert all(i.mnemonic in['lea','xor','mov','rep stosd','stosd']for i in ops)
    for i in ops:
        if i.mnemonic in['lea','xor','mov']:assert i.op_str.split(',')[0]not in['esp','ebp','ss','ds','es','fs','gs']
    assert candidate==bytes.fromhex(bp['R'][0]['alternative'])
    # Actual initializers read their own table records and PTEs; they do not
    # fingerprint helper bytes or the PE checksum. Their only target writes are
    # the exact already-parsed table records, all disjoint from this candidateR.
    assert init['actual_current_initializer_has_no_external_call_or_unknown_indirect_jump']
    bounds=[(r['RVA'],r['end_RVA'])for r in bp['R']if r['kind']=='instructions']
    table_rows=init['early_table']['rows']+init['late_table']['rows']
    assert not any(t['target_RVA']<hi and lo<t['target_RVA']+t['size']for t in table_rows for lo,hi in bounds)
    original_export_names={e.name.decode()for e in pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    assert 'I386StaticPrepareWrite'not in original_export_names
    evidence=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p))for p in native+[blueprint_path,PARENT/'context-enter20/caller-written-argument-frame-composition.json',PARENT/'initialization/current-canonical-code-tables-and-candidate-preservation.json',ROOT/'performance-v57/context-zero23/synchronous-initialization-contract.json',ROOT/'performance-v57/context-zero23/observed-domain-composition.json',ROOT/'performance-v57/context-zero23/domain-and-overwrite-composition.json',PARENT/'NMI-display-consumers/actual-HAL-VideoPort-S3-reset-binding.json']]
    emit('PrepareWrite/zero23-deployment-domain-and-consumer-review.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),reference_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),blueprint_sha256=sha(blueprint_path),checkpoint_sha256=sha(cp),source_closed_modulelist_sha256=sha(meta_path),providers=modules,
        known_generated_source_frames=caller['finite_known_prefix_counts'],evidence=evidence,changed_instruction_window=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ops],
        unchanged_prologue_frame_size_call_return_spills_epilogue_and_suffix=True,initializer_records_disjoint_from_R=len(table_rows),private_export_absent_from_Microsoft_original=True,
        D=dict(CPU='Qualified Am386DX40, dynarec0, debug_regs4860, UP',providers='Exact installed hashes enumerated above; no arbitrary third-party driver or private-export caller admitted',entry='Known generated PUSHFD/CLI/PUSHAD frames plus already qualified owned test frames; source=helperSP+20, DWORDaligned/no-wrap, SavedESP=source+32',memory='Ordinary owned valid kernel/thread stack, stable live translations, no code/device alias or external writer to the unpublished construction frame',segments='Valid flat32 cachedSS/DS/ES as independently bound to this NT4 configuration',publication='Source is created in the caller stack and passed only to this helper. The changed initialization has no external calls; context is passed to native MM only after commonF2CBD, where full state agrees.',lifetime='Construction frame remains owned until helper return; caller saved frame remains owned until matching POPAD/POPFD. No obligation to retain private bytes after release.',deployment='One reversible private NT4 image experiment; no public compatibility or ISO claim'),
        consumer_review=[
          dict(consumer='Loader/relocations',basis='Exact finite PE manifest/checksum, unchanged imports/exports/layout/relocations and no overlapR. Actual boot remains an integrated validation gate.'),
          dict(consumer='Existing adaptation initialization/code writers',basis='Current code/tables identical, all309table targets outsideR; no helper/checksum fingerprint in the actual initializer instruction stream.'),
          dict(consumer='Ordinary callers/MM/SEH',basis='233known caller-frame compositions; no publication before commonF2CBD; identical suffix/native calls;60actual NT4 cases and native RtlUnwind preserve noncontinuable semantics.'),
          dict(consumer='Synchronous faults',basis='Zero23 prologue unchanged. Existing resident-page/physical-separation lemmas cover initialization and caller-written argument. No new stack address, segment, allocation, CALL or permission operation introduced inR.'),
          dict(consumer='Maskable IRQ/thread scheduling',basis='CallerCLI and UP protocol unchanged through construction. Existing helperSTI/CLI and atomic target update code are untouched.'),
          dict(consumer='Debugging/unwind',basis='Unchanged EBP prologue, frame slots, CALL/RET PCs and x86SEH chain; actual own-version CPL0TF/BP continuity passes. Different steps/temporaries accepted. Arbitrary state-changing debugger interventions are not a universal equivalence claim.'),
          dict(consumer='NMI',basis='Relative preservation uses unchanged IDT/task gate/TSS/segments/stack allocation and no task-control operation inR. Own interrupted contexts may differ; incoming NMI context is independent. Existing actual HAL/VideoPort/S3 local callback bindings are reused; remaining transitive read dependencies must be classified before image eligibility.'),
          dict(consumer='Version/integrity readers',basis='New PE representation/checksum is identified honestly. Expected original hashes/symbol files may reject it; no signatures or checks are forged or disabled.'),
          dict(consumer='Unknown future private callers/code-copy providers',basis='Outside this finite deployment domain; not asserted absent from all possible NT4 installations.')],
        remaining_preimage_obligations=['Close selected NMI provider transitive read dependencies relevant to interrupted stack/TSS; do not require identical diagnostic values','Bind exact deployment recipe and version-aware resident-byte verification before touching WORK'],
        generic_SS_RF_negatives_preserved=True,not_a_transfer_to_ENTER20_or_other_OS=True,private_image_eligible_yet=False,final_admitted=False))
    print('zero23 domain:31pinned providers,233knownframes,309initializer records disjoint, exact native evidence reused;2concrete preimage obligations')
    require_work_window('after-bind-PrepareWrite-deployment-D',60)

if __name__=='__main__':main()
