"""New compositional caller-written argument / owned-frame provenance obligation."""
from v58_common import *
from formal_guard_v58 import prove
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM,X86_OP_REG
import z3

def main():
    kernel_path=PARENT/'context-zero20/direct-caller-census.json';imports_path=PARENT/'context-zero20/import-consumers/caller-bindings.json';win_path=PARENT/'context-domain-profile386-r1-caller-resolution.json'
    kernel=read(kernel_path);imports=read(imports_path);win=read(win_path);prefixes=[]
    for r in kernel['records']:prefixes.append(('ntoskrnl.exe',r['prefix_RVA'],r['prefix_bytes']))
    for module in imports['modules']:
        for r in module['prefixes']:prefixes.append((module['module'],r['prefix_RVA'],r['prefix_bytes']))
    prefixes.append(('win32k.sys',win['prefix_start'],win['prefix_bytes']))
    assert len(prefixes)==233;md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;records=[]
    for module,start,h in prefixes:
        raw=bytes.fromhex(h);ops=list(md.disasm(raw,start));assert sum(x.size for x in ops)==len(raw)
        assert [x.mnemonic for x in ops[:4]]==['pushfd','cli','pushal','mov']and ops[3].op_str=='ebp, esp'
        assert ops[-1].mnemonic=='call'
        stack_delta=-36;pushes=[];callnext_count=0
        for pos,op in enumerate(ops[4:-1],4):
            assert op.mnemonic not in ['sti','popfd','popal','ret','enter','leave','int','iret','iretd']
            if op.mnemonic=='call':
                assert op.operands[0].type==X86_OP_IMM and op.operands[0].imm==op.address+op.size
                assert ops[pos+1].mnemonic=='pop'and ops[pos+1].op_str=='ebx';stack_delta-=4;callnext_count+=1
            elif op.mnemonic=='pop':assert op.op_str=='ebx';stack_delta+=4
            elif op.mnemonic=='push':stack_delta-=4;pushes.append((stack_delta,op.op_str))
            else:
                assert op.mnemonic in ['mov','lea','add','sub','shl']
                if op.operands[0].type==X86_OP_REG:assert op.reg_name(op.operands[0].reg)not in ['esp','ebp','ss','ds','es','fs','gs']
        assert callnext_count==1 and stack_delta==-52 and len(pushes)==4 and pushes[2]==(-48,'ebp')
        records.append(dict(module=module,prefix_start=start,prefix_sha256=hashlib.sha256(raw).hexdigest(),source_argument_write_delta=-48,
            caller_PUSHAD_source_delta=-36,helper_entry_SP_delta=-56,cached_segments_not_reloaded=True,
            maskable_interrupts_disabled_through_callee_entry=True))
    q=z3.BitVec('CallerFrame58_EntrySP',32);calleeSP=q-e.bv(56);savedBP=q-e.bv(36);arg_write=q-e.bv(48);calleeBP=calleeSP-e.bv(4);arg_read=calleeBP+e.bv(12)
    shape=prove('CallerFrame58-233prefix-schema-frame-and-source-identity',z3.BoolVal(True),
        z3.Or(arg_read!=arg_write,savedBP!=calleeSP+e.bv(20),q-e.bv(4)!=savedBP+e.bv(32)))
    mem=z3.Array('CallerFrame58_RAM',z3.BitVecSort(32),z3.BitVecSort(8));memory=e.store(mem,arg_write,savedBP,4)
    for offset in [-4,-168,-172,-176,-180]:memory=e.store(memory,calleeSP+e.bv(offset),z3.BitVec('CallerFrame58_spill'+str(-offset),32),4)
    argument=prove('CallerFrame58-caller-written-argument-survives-prologue-and-CALL-spills',z3.BoolVal(True),e.load(memory,arg_read,4)!=savedBP,timeout_ms=15000)
    # Widen arithmetic so the upper-bound predicate actually detects carry-out.
    sp=z3.BitVec('CallerFrame58_HelperSP',32);wide=z3.ZeroExt(1,sp)
    bounds=prove('CallerFrame58-flat32-helper-live-interval-no-carry-or-borrow',z3.And(z3.UGE(sp,180),z3.ULE(sp,0xffffffc8),sp&3==0),
        z3.Or(z3.Extract(32,32,wide+e.bv(55,33))==1,z3.ULT(wide,e.bv(180,33)),(sp-e.bv(164))&3!=0))
    assert all(p['accepted']for p in [shape,argument,bounds])
    emit('context-enter20/caller-written-argument-frame-composition.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),proofs=[shape,argument,bounds],prefixes=records,
        source_bindings=[dict(path=str(p.relative_to(ROOT)),sha256=sha(p))for p in [kernel_path,imports_path,win_path]],
        finite_known_prefix_counts={'kernel':126,'imported':106,'win32k_indirect':1},
        caller_source_pointer_argument_is_written_to_exact_future_read_address=True,
        no_physical_page_injectivity_needed_for_preservation=True,
        relative_fault_statement='A successful caller PUSH of this argument already requires its present SS mapping. With unchanged valid cachedSS and stable owned translations, the earlier read has no new page/SS fault; this is conditional on supported caller/stack ownership, not inferred from a finite profile alone.',
        concurrency_statement='Known prefixes CLI before PUSHAD and do not STI before helper entry; UP compatibility guard and NMI/task-state guarantees remain independently required.',
        ordinary_owned_thread_or_kernel_stack_lifetime_is_a_precondition_not_a_new_observation=True,
        no_201497_and201535_cohort_merge_or_unobserved_caller_exclusion=True,
        no_whole_NT4_NMI_KD_or_admission_certificate=True,no_accepted_proofs_or_CPU_campaigns_replayed=True))
    print('PrepareWrite233known caller prefixes:frame/prologue provenance3new proofs; stable ownership and NMI remain explicit',flush=True)

if __name__=='__main__':main()
