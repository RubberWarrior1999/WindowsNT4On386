"""Measure the resident compatible bodies, not inherited CPU prefixes bypassed by v25."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM

def main():
    folder=OUT/'system-route-profile386-r2/reports/run';ram=folder/'guest-ram.bin';assert sha(ram)==read(folder/'result.json')['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();image=pe((REF/'sources/ntoskrnl.exe').read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;prior=read(OUT/'active-route-targets-r4.json');targets=prior['targets'];binding=[]
    late=read(ROOT/'boolean-v25/full/ntoskrnl.exe.json')['late']['rows']
    oldfreq=read(OUT/'system-route-profile386-r1-partial-analysis.json')['frequencies']
    for t in list(targets):
        if t['kind']!='adapted helper entry':continue
        at=t['RVA'];source_name=t['labels'][0].removesuffix('-static-adaptation')
        resident=cap.read(base+at,5);entry=next(md.disasm(resident,at,count=1));assert entry.mnemonic=='jmp'and entry.operands[0].type==X86_OP_IMM
        compatible=entry.operands[0].imm;assert compatible==at+0x19 and image.get_data(compatible,3)==cap.read(base+compatible,3)==bytes.fromhex('9cfa60')
        source=next(e for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name and e.name.decode()==source_name)
        disk_jump=next(i for i in md.disasm(image.get_data(source.address,20),source.address)if i.mnemonic=='jmp')
        actual_jump=next(i for i in md.disasm(cap.read(base+source.address,20),source.address)if i.mnemonic=='jmp')
        assert disk_jump.operands[0].imm==at and actual_jump.operands[0].imm==compatible
        helper_patch=next(r for r in late if r['rva']==at and r['kind']=='HELPER_DISPATCH_BYPASS')
        source_patch=next(r for r in late if disk_jump.address<=r['rva']<disk_jump.address+5 and r['kind']=='SOURCE_DISPATCH_BYPASS')
        binding.append(dict(export=source_name,export_RVA=source.address,disk_jump=dict(RVA=disk_jump.address,bytes=disk_jump.bytes.hex(),target=at),
            resident_jump=dict(RVA=actual_jump.address,bytes=actual_jump.bytes.hex(),target=compatible),
            helper_prefix_RVA=at,helper_resident_jump=resident.hex(),selected_compatible_body=compatible,
            source_manifest_helper_patch=helper_patch,source_manifest_source_patch=source_patch,
            old_prefix_observed_attested_entries=sum(r['attempts']for r in oldfreq if r['target']==t['id']),
            prefix_is_available_but_bypassed_in_steady_state=True,
            restoring_saving_prefix_not_current_steady_state_optimization_target=True))
        t.update(bytes=resident.hex(),first_instruction=entry.mnemonic+' '+entry.op_str,
            labels=[source_name+'-available-bypassed-helper-entry'],kind='inherited bypassed helper prefix',expected_resident_state=True)
        inst=next(md.disasm(image.get_data(compatible,15),compatible,count=1))
        targets.append(dict(id=len(targets)+1,module='ntoskrnl.exe',RVA=compatible,pc=base+compatible,bytes=inst.bytes.hex(),
            labels=[source_name+'-selected-compatible-body'],kind='actually selected existing scalar fallback',
            first_instruction=inst.mnemonic+' '+inst.op_str,static_presence_is_not_frequency=True))
        # ExchangeAdd starts with the retargeted jump itself; other exports start with an unchanged MOV.
        export_target=next(t for t in targets if t['module']=='ntoskrnl.exe'and t['RVA']==source.address)
        expected=next(md.disasm(cap.read(base+source.address,15),source.address,count=1))
        export_target.update(bytes=expected.bytes.hex(),first_instruction=expected.mnemonic+' '+expected.op_str,
            expected_resident_state=True)
    assert len(binding)==5
    emit('resident-scalar-Interlocked-selection.json',dict(source_RAM_sha256=sha(ram),source_manifest_sha256=sha(ROOT/'boolean-v25/full/ntoskrnl.exe.json'),
        kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),routes=binding,
        previous_zero_prefix_counts_not_a_global_unreachability_proof=True,
        actual_selected_resident_dispatch_binds_steady_state=True,
        no_new_v55_patch_or_contract_change=True,
        discarded_proposal='Do not optimize the POPAD/POPFD/PUSHFD prefix on the assumption that scalar steady-state calls execute it; v25 already bypasses that prefix.'))
    put(OUT/'active-route-targets-r5.txt',''.join(f"{t['pc']:x} {len(bytes.fromhex(t['bytes']))} {t['id']} {t['bytes']}\n"for t in targets).encode())
    emit('active-route-targets-r5.json',dict(prior,revision=5,target_count=len(targets),targets=targets,
        previous_revision_sha256=sha(OUT/'active-route-targets-r4.json'),resident_scalar_source_binding_sha256=sha(OUT/'resident-scalar-Interlocked-selection.json'),
        scalar_early_mismatch_is_possible_before_inherited_bypass_installation=True))
    protocol=read(OUT/'branch-route-predeclared-r2.json');protocol.update(revision=3,target_sha256=sha(OUT/'active-route-targets-r5.json'),
        scalar_body_selection_explicit=True,discarded_prefix_optimization_not_measured_as_hot=True)
    emit('branch-route-predeclared-r3.json',protocol)
    print('Five scalar routes bound to resident compatible bodies; bypassed CPU prefixes removed from hot optimization priority;',len(targets),'probes prepared',flush=True)

if __name__=='__main__':main()
