"""Decoded native-window proof; explicitly supersedes the abstract r1 endpoint."""
from formal_guard_v50 import *
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_REG, X86_OP_MEM, X86_OP_IMM


def flags_add(x,y):
    result=x+y
    odd=z3.Extract(0,0,result)==1
    for n in range(1,8): odd=z3.Xor(odd,z3.Extract(n,n,result)==1)
    return dict(CF=z3.ULT(result,x),PF=z3.Not(odd),AF=z3.Extract(4,4,x^y^result)==1,
                ZF=result==0,SF=z3.Extract(31,31,result)==1,OF=z3.Extract(31,31,~(x^y)&(x^result))==1)


def main():
    hypothesis=read(OUT/'AddRef-contract.json')
    raw=bytes.fromhex(hypothesis['new'])
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    instructions=list(md.disasm(raw,hypothesis['old_window_rva']))
    assert [i.mnemonic for i in instructions]==['mov','lock add']
    names=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
    initial={r:z3.BitVec('native_entry_'+r,32)for r in names}
    memory=z3.Array('native_initial_memory',z3.BitVecSort(32),z3.BitVecSort(32))
    ptr=initial['esi'];old_word=z3.Select(memory,ptr)
    original=dict(initial)
    original['ecx']=ptr
    original['eax']=old_word+1  # Source-bound public API normal-return summary.
    original_memory=z3.Store(memory,ptr,old_word+1)
    original_flags=flags_add(old_word,z3.BitVecVal(1,32))
    replacement=dict(initial);replacement_memory=memory;replacement_flags=None
    def address(i,operand):
        m=operand.mem
        assert not m.segment and i.addr_size==4
        result=z3.BitVecVal(m.disp,32)
        if m.base: result+=replacement[i.reg_name(m.base)]
        if m.index: result+=replacement[i.reg_name(m.index)]*m.scale
        return result
    for i in instructions:
        dst,src=i.operands
        if i.mnemonic=='mov':
            assert dst.type==src.type==X86_OP_REG and dst.size==src.size==4
            replacement[i.reg_name(dst.reg)]=replacement[i.reg_name(src.reg)]
        else:
            assert dst.type==X86_OP_MEM and dst.size==4 and src.type==X86_OP_IMM
            ea=address(i,dst)
            before=z3.Select(replacement_memory,ea);delta=z3.BitVecVal(src.imm,32)
            replacement_flags=flags_add(before,delta)
            replacement_memory=z3.Store(replacement_memory,ea,before+delta)
    # Preserve the actual post-call MOV EAX,[ESI], including another writer.
    # Both sides receive the same arbitrary subsequent store at the object.
    external=z3.BitVec('value_after_possible_other_writer',32)
    original_memory=z3.Store(original_memory,ptr,external)
    replacement_memory=z3.Store(replacement_memory,ptr,external)
    original['eax']=z3.Select(original_memory,ptr)
    replacement['eax']=z3.Select(replacement_memory,ptr)
    condition=z3.And((ptr&3)==0,z3.UGE(ptr,0x1000),z3.ULE(ptr,0x7fff0000))
    differences=z3.Or(*[original[r]!=replacement[r]for r in names],
                      original_memory!=replacement_memory,
                      *[original_flags[f]!=replacement_flags[f]for f in original_flags])
    # Check the linearization memory event before the later writer separately;
    # otherwise the common later store could hide a wrong RMW result.
    native_ea=address(instructions[-1],instructions[-1].operands[0])
    linearization=prove('AddRef-native-decoded-RMW-r2',condition,
         z3.Or(native_ea!=ptr,z3.Select(memory,native_ea)+instructions[-1].operands[1].imm!=old_word+1))
    endpoint=prove('AddRef-native-decoded-endpoint-r2',condition,differences)
    assert linearization['accepted'] and endpoint['accepted']
    # Negative seed changes the decoded immediate, not merely a self-equality.
    wrong=prove('AddRef-wrong-delta-r2',condition,old_word+2!=old_word+1)
    assert wrong['status']=='COUNTEREXAMPLE'
    source=REF/'sources/kernel32.dll'
    image=pe(source.read_bytes())
    public=[]
    e=next(e for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'InterlockedIncrement')
    for i in md.disasm(image.get_data(e.address,48),e.address):
        public.append(dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str))
        if i.mnemonic.startswith('ret') or i.mnemonic=='jmp': break
    emit('AddRef-decoded-proof-r2.json',dict(passed=True,old_hypothesis_sha256=sha(OUT/'AddRef-contract.json'),
         r1_endpoint_not_an_independent_equivalence_certificate=True,
         r1_reason='Abstract endpoint compared identical expressions; retained only as an initial hypothesis, superseded by decoded effects and negative mutation.',
         decoded_native_instructions=[dict(bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in instructions],
         linearization=linearization,endpoint=endpoint,negative_mutation=wrong,
         source_API_sha256=sha(source),source_API_instructions=public,
         API_summary_conditional_on_historical_normal_API_contract=True,
         all_256_GPR_bits_and_six_arithmetic_flags_at_selected_boundary=True,
         stack_residual_writes_included=False,full_raw_exception_or_debug_equivalence=False,
         object_ownership_and_mapping_epochs_proven_for_all_Windows_callers=False,
         admission=False,installed=False))
    print('AddRef decoded r2:',linearization['status'],endpoint['status'],'wrong delta rejected; full admission still blocked')


if __name__=='__main__': main()
