"""Local byte-offset save proof composed with an independent physical injectivity lemma."""
from v58_common import *
from formal_guard_audit_v58 import prove
import symbolic_physical_alias_general_v58 as e
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
import z3

def store(memory,off,value,n):
    value=e.fit(value,n*8)
    for i in range(n):memory=z3.Store(memory,z3.IntVal(off+i),z3.Extract(i*8+7,i*8,value))
    return memory

def load(memory,off,n):
    b=[z3.Select(memory,z3.IntVal(off+i))for i in reversed(range(n))]
    return z3.Concat(*b)if n>1 else b[0]

def main():
    bindings_path=OUT/'exceptions/selected-native-entry-prefixes.json';bindings=read(bindings_path);md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((ROOT/'performance-v55/original-sources/ntoskrnl.exe').read_bytes());rows=[]
    for entry in bindings['entries']:
        vector=entry['vector'];tag='NT4Local58_v'+str(vector);p=z3.BitVec(tag+'_SP',32)
        regs={r:z3.BitVec(tag+'_'+r,32)for r in ['eax','ecx','edx','ebx','ebp','esi','edi']};initial=dict(regs)
        flags=z3.BitVec(tag+'_delivered_FLAGS',32);pc=z3.BitVec(tag+'_delivered_PC',32);err=z3.BitVec(tag+'_error',32);seh=z3.BitVec(tag+'_PCR_SEH_read',32)
        segments={r:z3.BitVec(tag+'_'+r,16)for r in ['fs','ds','es','gs']};original_segments=dict(segments)
        memory=z3.Array(tag+'_local_stack_bytes',z3.IntSort(),z3.BitVecSort(8));offset=-16 if vector==14 else -12
        for off,value in [(-4,flags),(-8,e.bv(8)),(-12,pc)]:memory=store(memory,off,value,4)
        if vector==14:memory=store(memory,-16,err,4)
        consumed=[]
        def regvalue(name):
            if name=='esp':return p+e.bv(offset)
            if name=='ax':return z3.Extract(15,0,regs['eax'])
            if name=='bx':return z3.Extract(15,0,regs['ebx'])
            return regs[name]
        for op in md.disasm(bytes.fromhex(entry['resident_prefix_bytes']),entry['RVA']):
            consumed.append(op);a=op.operands;m=op.mnemonic
            if m=='push':
                if a[0].type==X86_OP_IMM:value=e.bv(a[0].imm)
                else:
                    name=op.reg_name(a[0].reg);value=z3.Concat(z3.BitVec(tag+'_segment_padding_'+str(op.address),16),segments[name])if name in segments else regvalue(name)
                offset-=4;memory=store(memory,offset,value,4)
            elif m=='sub':assert op.op_str.startswith('esp, ');offset-=a[1].imm
            elif m=='mov':
                if a[0].type==X86_OP_MEM:assert op.op_str=='word ptr [esp + 2], 0';memory=store(memory,offset+2,e.bv(0,16),2)
                else:
                    name=op.reg_name(a[0].reg)
                    if a[1].type==X86_OP_IMM:value=e.bv(a[1].imm,a[0].size*8)
                    elif a[1].type==X86_OP_MEM:assert op.op_str=='ebx, dword ptr fs:[0]';value=seh
                    else:value=regvalue(op.reg_name(a[1].reg))
                    if name in segments:segments[name]=e.fit(value,16)
                    elif name=='ax':regs['eax']=(regs['eax']&e.bv(0xffff0000))|z3.ZeroExt(16,e.fit(value,16))
                    else:regs[name]=e.fit(value,32)
                    if op.op_str=='ebp, esp':break
            else:raise AssertionError((m,op.op_str))
        assert consumed[-1].op_str=='ebp, esp'and offset==-116
        end=consumed[-1].address+consumed[-1].size;prefix=image.get_data(entry['RVA'],end-entry['RVA'])
        assert prefix==stock.get_data(entry['RVA'],len(prefix))==bytes.fromhex(entry['resident_prefix_bytes'])[:len(prefix)]
        fields={'eax':0x44,'ecx':0x40,'edx':0x3c,'ebx':0x5c,'ebp':0x60,'esi':0x58,'edi':0x54}
        violations=[load(memory,offset+at,4)!=initial[name]for name,at in fields.items()]
        violations += [regs['ebp']!=p-e.bv(116),regs['ebp']+e.bv(0x74)!=p,load(memory,offset+0x68,4)!=pc,
            load(memory,offset+0x6c,4)!=e.bv(8),load(memory,offset+0x70,4)!=flags,load(memory,offset+0x4c,4)!=seh,
            load(memory,offset+0x64,4)!=(err if vector==14 else e.bv(0))]
        violations += [load(memory,offset+at,2)!=original_segments[name]for name,at in [('gs',0x30),('es',0x34),('ds',0x38),('fs',0x50)]]
        domain=z3.And(z3.UGE(p,116),z3.ULE(p,0xffffff18),p&3==0,flags&e.bv(0x20000)==0,flags&e.bv(2)==2,err&e.bv(~3)==0)
        proof=prove('NT4Local58-vector'+str(vector)+'-decoded-save-fields',domain,z3.simplify(z3.Or(*violations)),timeout_ms=10000)
        rows.append(dict(vector=vector,start_RVA=entry['RVA'],end_RVA=end,prefix=prefix.hex(),stock_disk_resident_equal=True,proof=proof,
            GPR_offsets=fields,frame_bytes=116,EIP_offset=0x68,CS_offset=0x6c,FLAGS_offset=0x70,error_code_offset=0x64,
            interrupted_CPL0_ESP='frame+0x74; no hardware ESP push in CPL0'))
    p=z3.BitVec('NT4Local58_PhysicalSP',32);i=z3.BitVec('NT4Local58_ByteA',32);j=z3.BitVec('NT4Local58_ByteB',32)
    injective=prove('NT4Local58-physical-frame-byte-injectivity',z3.And(z3.ULT(i,116),z3.ULT(j,116),i!=j),
        e.physical(p-e.bv(116)+i)==e.physical(p-e.bv(116)+j),timeout_ms=10000)
    separation=read(OUT/'exceptions/save-prefix-r1-separation-status-recovery.json');passed=all(r['proof']['accepted']for r in rows)and injective['accepted']and separation['accepted']
    emit('exceptions/native-CPL0-save-prefix-local-contract.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),passed=passed,rows=rows,physical_injectivity=injective,
        reused_separation_status_sha256=sha(OUT/'exceptions/save-prefix-r1-separation-status-recovery.json'),entry_bindings_sha256=sha(bindings_path),
        composition='Exact decoded byte-offset stack semantics plus physical injectivity within116B maps the local stack model into ordinary paged RAM, without assuming page-mapping injectivity. The separately recovered separation lemma excludes overlap with helper context atESP+28..+155.',
        source_of_seven_GPR_EIP_CS_deliveredFLAGS_error_selector_and_ESP_geometry_is_actual_NT4_code=True,
        segment_push_high16_padding_overapproximated_and_not_promised=True,
        delivered_FLAGS_not_equated_to_live_prefault_RF_TF_IF=True,
        helper_synthetic128B_context_only_matches_native_consumed_subset_not_a_return_frame=True,
        original_R1_combined_query_classifications_not_invented_or_replayed=True,
        ordinary_owned_stack_successful_descriptor_loads_and_CPL0_nonVM_preconditions=True,
        no_full_KD_IRET_descriptor_fault_or_native_delivery_certificate=True,no_admission=True))
    call=next(md.disasm(image.get_data(0x4214a,5),0x4214a));old=next(md.disasm(stock.get_data(0x4214a,5),0x4214a))
    emit('exceptions/PF-save-prefix-source-supplement.json',dict(time_UTC=utcnow(),entry_bindings_sha256=sha(bindings_path),
        complete_save_prefixes_stock_disk_resident_equal=True,PF_later_call_RVA=0x4214a,
        stock_call=dict(bytes=old.bytes.hex(),asm=old.mnemonic+' '+old.op_str),adapted_call=dict(bytes=call.bytes.hex(),asm=call.mnemonic+' '+call.op_str),
        first192byte_slice_ended_mid_CALL_operand=True,late_call_change_is_outside_native_save_prefix_and_candidate_R=True))
    print('NT4 decoded CPL0 save fields/local stack + physical composition:',passed,'new proofs',len(rows)+1,flush=True)

if __name__=='__main__':main()
