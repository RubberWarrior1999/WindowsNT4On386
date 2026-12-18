"""Compose one proved pure register window with its real exported-function CFG."""
from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86 import X86_OP_IMM
import importlib

def main():
    sys.dont_write_bytecode=True;sys.path.append(str(ROOT.parent/'win2000-386-plan'))
    engine=importlib.import_module('synth_x86_perf_v61');engine.OUT=OUT/'GDI-SMT'
    method=Path(engine.__file__);put(OUT/'methods'/method.name,method.read_bytes())
    path=REF/'consumer-images/gdi32.dll';image=pe(path.read_bytes());base=image.OPTIONAL_HEADER.ImageBase
    old=bytes.fromhex('8bc76bc0288bd603c63bf0');new=bytes.fromhex('8d04bf8bd68d44c6003bf0');a=0x16d32;b=a+len(old);entry=0x16d05;end=0x16dfc
    assert image.get_data(a,len(old))==old and len(old)==len(new)
    assert any(e.name==b'PolyTextOutW' and e.address==entry for e in image.DIRECTORY_ENTRY_EXPORT.symbols)
    proof=engine.prove(old,new);assert proof['proved']and proof['precondition_feasible']and proof['precondition']=='true'
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;todo=[entry];instructions={};edges={};calls=[];outside=[]
    while todo:
        pc=todo.pop()
        if pc in instructions:continue
        if not entry<=pc<end:outside.append(pc);continue
        op=next(md.disasm(image.get_data(pc,15),pc,count=1));instructions[pc]=op
        targets=[]
        if op.group(CS_GRP_RET):pass
        elif op.group(CS_GRP_JUMP):
            assert op.operands[0].type==X86_OP_IMM,('Computed jump',pc)
            targets.append(op.operands[0].imm)
            if op.mnemonic!='jmp':targets.append(pc+op.size)
        else:
            targets.append(pc+op.size)
            if op.group(CS_GRP_CALL):calls.append(dict(pc=pc,asm=op.mnemonic+' '+op.op_str,returns_to=pc+op.size))
        edges[pc]=targets;todo.extend(targets)
    assert not outside,outside
    covered={}
    for pc,op in instructions.items():
        for byte in range(pc,pc+op.size):assert byte not in covered,('Overlapping decode',pc);covered[byte]=pc
    pred={pc:set()for pc in instructions}
    for pc,targets in edges.items():
        for target in targets:pred[target].add(pc)
    dom={pc:({entry}if pc==entry else set(instructions))for pc in instructions}
    changed=True
    while changed:
        changed=False
        for pc in sorted(instructions):
            if pc==entry:continue
            now={pc}|set.intersection(*(dom[p]for p in pred[pc]))
            if now!=dom[pc]:dom[pc]=now;changed=True
    assert a in instructions and b in instructions and entry in dom[a]
    region={pc for pc in instructions if a<=pc<b}
    incoming=[dict(source=pc,target=t)for pc,targets in edges.items()for t in targets if t in region and pc not in region]
    assert incoming==[dict(source=0x16d2f,target=a)]
    assert all(not instructions[pc].group(CS_GRP_CALL)and not instructions[pc].group(CS_GRP_JUMP)for pc in region)
    assert entry>>12==a>>12==(b-1)>>12
    profile=ROOT/'superopt-v36/REPORT-EN.md';text=profile.read_text()
    assert 'Performance permits changed TF/#DB sequences; debugger correctness on modified code still requires validation.'in text
    emit('Performance-profile-application.json',dict(source=str(profile),sha256=sha(profile),
        changed_TF_DB_sequences_already_permitted=True,functional_debugger_still_required=True,
        v50_single_step_counterexamples_preserved=True,
        changed_instruction_boundaries_alone_do_not_reject_Performance=True,
        memory_atomicity_exceptions_recovery_requirements_not_relaxed=True))
    emit('GDI-PolyTextOutW-function-contract.json',dict(source=str(path),source_sha256=sha(path),
        export='PolyTextOutW',entry=entry,end=end,window=[a,b],old=old.hex(),new=new.hex(),
        proof=proof,source_model_snapshot=str(OUT/'methods'/method.name),source_model_sha256=sha(method),
        reachable_instructions=[dict(rva=pc,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str,successors=edges[pc])for pc,op in sorted(instructions.items())],
        calls=calls,computed_jumps_in_this_function=0,external_CFG_edges=outside,
        incoming_window_edges=incoming,entry_dominates_window=True,
        old_and_new_no_data_memory_accesses=True,old_and_new_stack_accesses=0,
        function_entry_and_whole_window_in_same_page=True,
        final_all_GPR_and_six_flags_match=True,nonarithmetic_flags_unmodified_by_admitted_opcodes=True,
        unchanged_suffix_has_identical_registers_flags_and_memory=True,
        source_invalid_count_paths_bypass_window=True,
        strict_step_sequence_equivalence=False,Performance_debugger_test_pending=True,
        whole_module_computed_entries_and_internal_code_templates_pending=True,
        raw_async_context_equality_not_claimed=True,system_admission=False,
        decision='Normal whole-function composition closed; perform debugger/fault and code-consumer checks before system admission'))
    print('GDI PolyTextOutW: fresh SAT-domain register proof,',len(instructions),'reachable instructions, one window entry; debugger/code-consumer obligations remain',flush=True)

if __name__=='__main__':main()
