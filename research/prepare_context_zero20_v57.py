"""Material new active-path hypothesis: skip12 zero stores overwritten later.

Preserve the final128-byte context; no placement/integration or timing claim.
"""
from v57_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM

def main():
    manifest=read(ROOT/'performance-v56/context-LEA/full-helper-manifest.json')
    raw=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();assert hashlib.sha256(raw).hexdigest()==manifest['original_sha256']
    start=0xf2c40;cut=0xf2c61;old_end=0xf2c68;end=start+len(raw)
    assert raw[cut-start:old_end-start].hex()=='b920000000f3ab'
    code='mov ecx,15;rep stosd;lea edi,[edi+12];stosd;stosd;stosd;lea edi,[edi+36];stosd;stosd;'
    replacement=assemble(code,cut);growth=len(replacement)-(old_end-cut);assert growth==11
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;mapping=[];candidate=bytearray()
    def pos(a):
        assert not cut<a<old_end,('entry into replaced initialization',hex(a))
        return a+growth if old_end<=a<end else a
    for op in md.disasm(raw,start):
        if cut<op.address<old_end:continue
        pc=start+len(candidate);assert pc==pos(op.address)
        new=bytearray(replacement if op.address==cut else op.bytes)
        if op.address!=cut and(op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL)):
            assert op.operands[0].type==X86_OP_IMM;delta=pos(op.operands[0].imm)-pc-op.size
            assert op.imm_size in [1,4]and -(1<<(8*op.imm_size-1))<=delta<(1<<(8*op.imm_size-1))
            new[op.imm_offset:op.imm_offset+op.imm_size]=delta.to_bytes(op.imm_size,'little',signed=True)
        mapping.append(dict(original_RVA=op.address,candidate_RVA=pc,original_bytes=op.bytes.hex(),candidate_bytes=new.hex()))
        candidate.extend(new)
    assert len(candidate)==540 and sum(i.size for i in md.disasm(candidate,start))==540
    put(OUT/'context-zero20/candidate-helper.bin',bytes(candidate));put(OUT/'context-zero20/replacement.asm',code.encode())
    emit('context-zero20/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        parent_source_manifest_sha256=sha(ROOT/'performance-v56/context-LEA/full-helper-manifest.json'),
        original_sha256=hashlib.sha256(raw).hexdigest(),candidate_sha256=hashlib.sha256(candidate).hexdigest(),
        original_size=529,candidate_size=540,code_growth_bytes=11,actual_PE_bytes_recovered=0,
        helper_entry_RVA=start,replacement_RVA=cut,replacement=replacement.hex(),PC_mapping=mapping,
        zero_dwords_original=32,zero_dwords_candidate=20,skipped_offsets=[0x3c,0x40,0x44,0x54,0x58,0x5c,0x60,0x64,0x68,0x6c,0x70,0x74],
        skip_reason='All12 fields are overwritten before any guard, helper return, or external MM call; source-context alias or exceptional observers may invalidate equivalence and must be checked',
        initial_hypothesis_only=True,FLAGS_preserving_LEA_and_STOSD_used=True,zeroing_final_EDI_EAX_ECX_same=True,
        required_domain='Saved source context must not overlap skipped context slots physically while copied; full initialized context compared before guards. Actual selected scalar caller relation must be discharged separately.',
        planned_new_byte_cases='Paired helper and complete selected scalar entries, new inputs; adversarial source overlap negative; no prior accepted campaign replay',
        exception_debug_NMI_intermediate_stack_and_instruction_fetch_open=True,
        stack_data_not_added_to_R=True,no_guard_permission_or_atomicity_change=True,
        no_inplace_room_or_placement_certificate=True,no_system_binary_or_ISO_patch_or_admission=True))
    print('New PrepareWrite zero20 hypothesis staged:32->20 zero stores, full context later restored;529->540B, no timing or admission claim',flush=True)

if __name__=='__main__':main()
