"""Native NT4 NMI routing from closed captures: task gate, not same-stack entry.

Corrects scope of the retained abstract same-CPL NMI-frame counterexamples.
No NMI delivered, no task-switch/handler/port-I/O replay and no admission.
"""
from v56_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM


def descriptor(raw):
    return dict(raw=raw.hex(),base=struct.unpack_from('<H',raw,2)[0]|(raw[4]<<16)|(raw[7]<<24),
        limit=struct.unpack_from('<H',raw)[0]|((raw[6]&15)<<16),access=raw[5])


def main():
    kernel=pe((REF/'sources/ntoskrnl.exe').read_bytes());orig=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    halpath=ROOT/'reports/installed-boot/disk.img-hal.dll';hal=pe(halpath.read_bytes());base=kernel.OPTIONAL_HEADER.ImageBase
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;records=[]
    for folder in[ROOT/'performance-v55/selected-route-steady386-r2/reports/run',OUT/'CAS-window386-r1/reports/run']:
        meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];c=Resident.__new__(Resident);c.data=ram.read_bytes()
        val=lambda a:struct.unpack('<I',c.read(a,4))[0]
        idt=val(0xffdff038);gdt=val(0xffdff03c);current=val(0xffdff040)
        gate=c.read(idt+2*8,8);lo,selector,attr,hi=struct.unpack('<4H',gate)
        assert(attr>>8)&15==5 and selector==0x58
        d=descriptor(c.read(gdt+selector,8));assert d['access']==0x89
        tss=c.read(d['base'],0x68);entry=struct.unpack_from('<I',tss,0x20)[0];stack=struct.unpack_from('<I',tss,0x38)[0]
        assert entry==base+0x400ec and struct.unpack_from('<I',tss,0x4c)[0]==8
        current_desc=descriptor(c.read(gdt+0x28,8));assert current_desc['base']==current and current_desc['access']==0x8b
        body=kernel.get_data(0x400ec,0x79);assert body==orig.get_data(0x400ec,0x79)==c.read(entry,0x79)
        target=val(base+0x448a8);halbase=next(r['base']for r in meta['loaded_kernel_modules']if r['module'].lower()=='hal.dll')
        assert target==halbase+0x2cf2
        halbody=hal.get_data(0x2cf2,0x143);assert c.read(target,len(halbody))==halbody
        records.append(dict(folder=str(folder.relative_to(ROOT)),RAM_sha256=sha(ram),IDT=idt,GDT=gdt,
            vector2_gate=dict(raw=gate.hex(),type=5,TSS_selector=selector,offset_fields_ignored_not_handler_PC=True),
            incoming_TSS_descriptor=d,incoming_TSS_EIP=entry,incoming_TSS_ESP=stack,
            PCR_current_TSS=current,GDT28_busy_TSS=current_desc,CPU_hidden_TR_not_captured=True,
            current_TSS_dynamic_fields_not_a_live_register_snapshot=True,
            kernel_native_entry_sha256=hashlib.sha256(body).hexdigest(),kernel_original_disk_RAM_equal=True,
            HalHandleNMI_IAT=base+0x448a8,HalHandleNMI_target=target,HAL_disk_RAM_equal=True,HAL_body_sha256=hashlib.sha256(halbody).hexdigest()))
    halops=list(md.disasm(halbody,0x2cf2));by={i.address:i for i in halops};assert sum(i.size for i in halops)==len(halbody)
    # Reachability assumes ordinary returns from called routines. Their internal
    # exceptions, hardware I/O and nonlocal exits remain outside this CFG.
    todo=[0x2cf2];seen=set();edges=[];terminals=[]
    while todo:
        pc=todo.pop()
        if pc in seen:continue
        seen.add(pc);op=by[pc];assert op.mnemonic not in['ret','retf','iretd']
        nxt=pc+op.size
        if op.group(CS_GRP_JUMP):
            assert op.operands[0].type==X86_OP_IMM;dest=op.operands[0].imm;assert dest in by
            edges.append((pc,dest));todo.append(dest)
            if op.mnemonic!='jmp':edges.append((pc,nxt));todo.append(nxt)
            elif dest==pc:terminals.append(pc)
        else:assert nxt in by;edges.append((pc,nxt));todo.append(nxt)
    assert terminals==[0x2e33]
    imports={x.address:x.name.decode()for dll in hal.DIRECTORY_ENTRY_IMPORT for x in dll.imports if x.name}
    assert imports[0x80015344]=='KeBugCheckEx'and imports[0x800153cc]=='KeEnterKernelDebugger'
    emit('native-NMI/taskgate-source-binding.json',dict(captures=records,HAL_source_sha256=sha(halpath),
        kernel_entry_instructions=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in md.disasm(body,0x400ec)],
        HAL_native_CFG_reachable_instructions=len(seen),HAL_native_CFG_edges=edges,
        HAL_no_normal_RET_and_terminal_self_loop_RVA='0x2e33',
        HAL_conditional_KeBugCheckEx_RVA='0x2e13',HAL_conditional_debugger_call_RVA='0x2e2d',
        CFG_assumes_called_routines_return_and_excludes_exception_and_IO_semantics=True,
        native_kernel_entry_has_IRETD_with_NT_but_selected_HAL_no_ordinary_return=True,
        abstract_same_stack_NMI_negative_not_an_instantiation_of_selected_NT4_vector2=True,
        architecture_task_switch_saves_interrupted_GPR_FLAGS_in_outgoing_TSS_not_same_CPL_interrupt_frame=True,
        actual_task_switch_hardware_delivery_hidden_TR_faults_HAL_debugger_dump_and_return_not_certified=True,
        different_intermediate_EDX_FLAGS_still_require_task_context_and_consumer_continuity=True,
        no_claim_actual_original_NT4_NMI_returns_to_service_and_leaves_the_abstract_stack_residue=True,
        no_accepted_test_replayed_no_patch_or_candidate_admission=True,
        architecture_sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/s07_05.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_06.htm']))
    print('NT4 vector2 bound in2 captures:taskgate58 ->TSS ->native400EC ->HalHandleNMI; HAL normal CFG has noRET and terminal loop. Abstract same-stack NMI not selected-route certificate',flush=True)


if __name__=='__main__':main()
