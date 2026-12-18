"""Decode the actual NT4 CPL0 save prefix; no claim about full KD/IRET recovery."""
from v58_common import *
from formal_guard_v58 import prove
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
import z3

def main():
    source=OUT/'exceptions/selected-native-entry-prefixes.json';bindings=read(source);md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[]
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes())
    for entry in bindings['entries']:
        vector=entry['vector'];s=e.State('NT4Save58_v'+str(vector));p=z3.BitVec('NT4Save58_v'+str(vector)+'_CPL0_SP',32)
        initial=dict(s.r);initial['esp']=p;flags=z3.BitVec('NT4Save58_v'+str(vector)+'_delivered_EFLAGS',32);pc=z3.BitVec('NT4Save58_v'+str(vector)+'_delivered_EIP',32)
        error=z3.BitVec('NT4Save58_v'+str(vector)+'_hardware_error',32);seh=z3.BitVec('NT4Save58_v'+str(vector)+'_PCR_SEH',32)
        segments={r:z3.BitVec('NT4Save58_v'+str(vector)+'_initial_'+r,16)for r in ['fs','ds','es','gs']};before_segments=dict(segments)
        memory=s.memory
        for off,value in [(-4,flags),(-8,e.bv(8)),(-12,pc)]:memory=e.store(memory,p+e.bv(off),value,4)
        if vector==14:memory=e.store(memory,p-e.bv(16),error,4)
        s.memory=memory;s.r['esp']=p-e.bv(16 if vector==14 else 12);consumed=[]
        for op in md.disasm(bytes.fromhex(entry['resident_prefix_bytes']),entry['RVA']):
            consumed.append(op);args=op.operands;m=op.mnemonic
            if m=='push':
                a=args[0]
                if a.type==X86_OP_IMM:value=e.bv(a.imm)
                else:
                    reg=op.reg_name(a.reg)
                    value=z3.Concat(z3.BitVec('NT4Save58_v'+str(vector)+'_unspecified_push_high_'+str(op.address),16),segments[reg])if reg in segments else s.getreg(reg)
                s.push(value)
            elif m=='sub':assert op.op_str.startswith('esp, ');s.r['esp']=s.r['esp']-e.bv(args[1].imm)
            elif m=='mov':
                if args[0].type==X86_OP_MEM:
                    assert op.op_str=='word ptr [esp + 2], 0';s.memory=e.store(s.memory,s.r['esp']+e.bv(2),e.bv(0,16),2)
                else:
                    reg=op.reg_name(args[0].reg)
                    if args[1].type==X86_OP_IMM:value=e.bv(args[1].imm,args[0].size*8)
                    elif args[1].type==X86_OP_MEM:assert op.op_str=='ebx, dword ptr fs:[0]';value=seh
                    else:value=s.getreg(op.reg_name(args[1].reg))
                    if reg in segments:segments[reg]=e.fit(value,16)
                    else:s.setreg(reg,value)
                    if reg=='ebp'and op.op_str=='ebp, esp':break
            else:raise AssertionError(('Unexpected actual save-prefix instruction',hex(op.address),m,op.op_str))
        assert consumed[-1].op_str=='ebp, esp';frame=s.r['ebp'];end=consumed[-1].address+consumed[-1].size
        prefix=image.get_data(entry['RVA'],end-entry['RVA']);assert prefix==stock.get_data(entry['RVA'],len(prefix))==bytes.fromhex(entry['resident_prefix_bytes'])[:len(prefix)]
        offsets={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}
        violations=[frame!=p-e.bv(0x74),frame+e.bv(0x74)!=initial['esp'],e.load(s.memory,frame+e.bv(0x68),4)!=pc,
            e.load(s.memory,frame+e.bv(0x70),4)!=flags,e.load(s.memory,frame+e.bv(0x6c),4)!=e.bv(8),e.load(s.memory,frame+e.bv(0x4c),4)!=seh]
        violations += [e.load(s.memory,frame+e.bv(offset),4)!=initial[r]for r,offset in offsets.items()]
        violations += [e.load(s.memory,frame+e.bv(offset),2)!=before_segments[r]for r,offset in [('gs',0x30),('es',0x34),('ds',0x38),('fs',0x50)]]
        violations.append(e.load(s.memory,frame+e.bv(0x64),4)!=(error if vector==14 else e.bv(0)))
        domain=z3.And(z3.UGE(p,116),z3.ULE(p,0xffffff18),p&3==0,flags&e.bv(0x20000)==0,flags&e.bv(2)==2,error&e.bv(~3)==0)
        proof=prove('NT4Save58-actual-CPL0-vector'+str(vector)+'-field-encoding',domain,z3.Or(*violations),timeout_ms=15000)
        rows.append(dict(vector=vector,start_RVA=entry['RVA'],end_RVA=end,prefix_bytes=prefix.hex(),stock_disk_resident_equal=True,proof=proof,
            actual_frame_bytes=0x74,defined_GPR_field_offsets=offsets,EIP_offset=0x68,CS_offset=0x6c,delivered_FLAGS_offset=0x70,error_code_offset=0x64,
            kernel_interrupted_ESP_reconstructed_as='frame+0x74, not a hardware-pushed ESP slot in CPL0'))
    p=z3.BitVec('NT4Save58_SeparationSP',32);i=z3.BitVec('NT4Save58_TrapByte',32);j=z3.BitVec('NT4Save58_ContextByte',32)
    separation=prove('NT4Save58-hardware-and-save-prefix-stack-versus-live-helper-context',z3.And(z3.ULT(i,116),z3.ULT(j,128)),
        e.physical(p-e.bv(116)+i)==e.physical(p+e.bv(28)+j))
    assert all(r['proof']['accepted']for r in rows)and separation['accepted']
    emit('exceptions/native-CPL0-save-prefix-contract.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),entry_bindings_sha256=sha(source),rows=rows,separation=separation,
        model='Actual decoded PUSH/MOV/SUB prefix plus architectural delivered CPL0 frame; ordinary stable flat stack/RAM and successful descriptor loads.',
        unspecified_high16_segment_push_padding_not_claimed_equal=True,
        all7_stored_GPRs_ESP_geometry_EIP_CS_delivered_FLAGS_and_selectors_proved=True,
        delivered_FLAGS_not_assumed_identical_to_prefault_RF_TF_IF=True,
        physical_page_mapping_not_assumed_injective=True,
        helper_synthetic_context_offsets_match_native_subset_but_are_not_a_real_return_frame=True,
        original_kernel_entry_prefixes_not_existing_adaptations=True,
        later_handlers_KD_context_conversion_actual_return_and_descriptor_faults_remain_separate=True,
        no_CPL3_debug_certificate_transferred_to_CPL0=True,no_native_delivery_or_system_admission_claim=True))
    # Explain the broader192byte PF binding without falsely labeling its save prefix adapted.
    call=next(md.disasm(image.get_data(0x4214a,5),0x4214a));old=next(md.disasm(stock.get_data(0x4214a,5),0x4214a))
    emit('exceptions/PF-prefix-source-scope-supplement.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original192byte_binding_sha256=sha(source),all_three_complete_save_prefixes_stock_disk_resident_equal=True,
        PF_later_call_RVA=0x4214a,stock_call=dict(bytes=old.bytes.hex(),asm=old.mnemonic+' '+old.op_str),adapted_call=dict(bytes=call.bytes.hex(),asm=call.mnemonic+' '+call.op_str),
        earlier192byte_slice_ends_mid_call_operand=True,late_call_adaptation_does_not_make_save_prefix_nonoriginal=True,
        candidate_R_does_not_overlap_this_entry_or_call=True,no_guest_or_image_changed=True))
    print('NT4 CPL0 actual save prefixes:3field-encoding proofs and1physical separation pass; full KD/return still separate',flush=True)

if __name__=='__main__':main()
