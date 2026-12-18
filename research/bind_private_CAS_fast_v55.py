"""Resolve the actual QSI detour and distinguish its resident fast path from the complete fallback."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;base=image.OPTIONAL_HEADER.ImageBase
    entry=next(md.disasm(image.get_data(0x588bc,15),0x588bc,count=1));assert entry.mnemonic=='jmp'and entry.operands[0].type==X86_OP_IMM
    fast=entry.operands[0].imm;prototype=read(ROOT/'cas-fast-v20/cas.json');assert fast==prototype['fast_rva']==0xfa080
    n=prototype['fast_size'];source=pe((ROOT/'cas-fast-v20/ntoskrnl.exe').read_bytes());raw=image.get_data(fast,n)
    assert raw==source.get_data(fast,n)
    folder=OUT/'branch-route-profile386-r1/reports/run';ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();assert cap.read(base+fast,n)==raw
    assert cap.read(base+0x588bc,5)==entry.bytes
    pending=[fast];seen={};calls=[];exits=[]
    while pending:
        pc=pending.pop()
        if pc in seen:continue
        i=next(md.disasm(image.get_data(pc,15),pc,count=1));seen[pc]=i;nxt=pc+i.size
        if i.group(CS_GRP_RET):exits.append(dict(RVA=pc,kind='ret',argument_bytes=i.op_str));continue
        if i.group(CS_GRP_CALL):
            assert i.operands[0].type==X86_OP_IMM
            if i.operands[0].imm!=nxt:calls.append(dict(RVA=pc,target=i.operands[0].imm))
        if i.group(CS_GRP_JUMP):
            assert i.operands[0].type==X86_OP_IMM;dest=i.operands[0].imm
            if fast<=dest<fast+n:pending.append(dest)
            else:exits.append(dict(RVA=pc,kind='jump boundary',target=dest))
            if i.mnemonic=='jmp':continue
        assert fast<=nxt<fast+n;pending.append(nxt)
    assert calls==[dict(RVA=0xfa0f4,target=0xf2c00)]
    assert {e.get('target')for e in exits if e['kind']=='jump boundary'}=={0xf9f60,0x588c2}
    assert any(e['kind']=='ret'for e in exits)
    writes=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in seen.values()
        if i.mnemonic=='mov'and i.op_str.startswith('byte ptr [ebx + 0xf9c90],')]
    assert len(writes)==2
    record=dict(kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),source_RAM_sha256=sha(ram),
        actual_QSI_entry=dict(RVA=entry.address,bytes=entry.bytes.hex(),target=fast),fast_RVA=fast,fast_bytes=n,
        fast_body_sha256=hashlib.sha256(raw).hexdigest(),retained_prototype_metadata_sha256=sha(ROOT/'cas-fast-v20/cas.json'),
        retained_prototype_installed_flag_is_historical_not_current_reference_state=True,
        current_protected_reference_and_resident_body_are_byte_identical_to_retained_fast_body=True,
        instructions=[dict(RVA=pc,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for pc,i in sorted(seen.items())],
        direct_calls=calls,exit_boundaries=exits,additional_positive_negative_cache_writers=writes,
        actual_fast_body_is_existing_adaptation_not_original_NT4=True,
        prior_worker_probe_RVA=0xf9d40,prior_worker_role='Complete fallback worker; one observed entry does not count all private CAS calls',
        fast_checks=['Caller-owned current user trap frame and mode','UP genuine386 admission/cache','PASSIVE/current IRQL guard','Four-byte valid user range without overflow or page crossing','User-present-writable PDE/PTE without large pages','Ordinary physical RAM ranges excluding VGA hole','CLI-held read/compare/write and native fallback on rejection'],
        no_direct_MDL_or_memory_manager_call_in_fast_body=True,
        no_memory_permission_or_recovery_guards_removed=True,
        original_full_fallback_and_native_public_QSI_boundaries_preserved=True,
        all_writer_alias_residency_fault_debug_NMI_DMA_and_composed_contracts_still_require_scope=True,
        no_new_v55_CAS_optimization_integrated=True)
    emit('actual-private-CAS-fast-selection.json',record)
    previous=read(OUT/'active-route-targets-r7.json');targets=previous['targets']
    for t in targets:
        if t['pc']==base+0xf9d40:t['labels']=['CAS-complete-fallback-worker'];t['kind']='complete existing fallback, not private fast worker'
        if t['pc']==base+0xf9f60:t['labels']=['CAS-complete-fallback-gate'];t['kind']='complete existing fallback gate, not primary QSI detour'
    for at,label in[(fast,'CAS-actual-fast-entry'),(0xfa1a0,'CAS-fast-commit-read'),(0xfa1ac,'CAS-fast-success-write'),
        (0xfa1b0,'CAS-fast-mismatch-write-old'),(0xfa1bd,'CAS-fast-return'),(0xfa1c5,'CAS-fast-to-complete-fallback'),
        (0xfa1cf,'CAS-public-native-QSI-body')]:
        assert not any(t['pc']==base+at for t in targets)
        i=next(md.disasm(image.get_data(at,15),at,count=1));targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=at,pc=base+at,
            bytes=i.bytes.hex(),labels=[label],kind='actually selected private CAS fast or fallback frontier',
            first_instruction=i.mnemonic+' '+i.op_str,static_presence_is_not_frequency=True))
    put(OUT/'active-route-targets-r8.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r8.json',dict(previous,revision=8,target_count=len(targets),targets=targets,
        previous_revision_sha256=sha(OUT/'active-route-targets-r7.json'),actual_private_CAS_binding_sha256=sha(OUT/'actual-private-CAS-fast-selection.json')))
    protocol=read(OUT/'branch-route-predeclared-r5.json');protocol.update(revision=6,target_sha256=sha(OUT/'active-route-targets-r8.json'),
        additional_new_obligation='Measure actual private fast CAS selection/commit/return versus complete fallback; prior cohort did not probe primary fast entry',
        accepted_functional_phase_or_AA_not_repeated_for_acceptance=True,
        same_small_stimulus_only_for_newly_resolved_route_measurement=True)
    emit('branch-route-predeclared-r6.json',protocol)
    emit('branch-route-profile386-r1-private-CAS-interpretation.json',dict(
        prior_analysis_sha256=sha(OUT/'branch-route-profile386-r1-predicate-analysis.json'),
        role_correction='private_CAS_worker_entries=1 means complete slow fallback at F9D40, not all CAS operations; primary fast entry is separately resolved and must be measured',
        no_observation_changed_or_discarded=True,existing_fast_source_binding_sha256=sha(OUT/'actual-private-CAS-fast-selection.json')))
    print('Actual private CAS fast body bound:',hex(fast),n,'bytes; resident/source equal; old complete worker separated;',len(targets),'probes prepared',flush=True)

if __name__=='__main__':main()
