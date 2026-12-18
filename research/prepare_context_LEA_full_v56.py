"""Stage the already qualified LEA window in the complete resident helper.

No PE/ISO/guest system write. Reuse parent proof-cache checks without solver replay.
"""
from v56_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM


def main():
    b=next(r for r in read(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')['full_selected_body_bindings']if r['name']=='PrepareWrite')
    raw=bytes.fromhex(b['resident_bytes']);start=b['RVA'];end=start+len(raw);cut=0xf2c6b
    assert len(raw)==529 and raw[cut-start:cut-start+6]==bytes.fromhex('8dbd70ffffff')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;ops=list(md.disasm(raw,start))
    assert sum(o.size for o in ops)==len(raw)
    def position(a):
        assert not cut<a<cut+6,('interior entry',hex(a))
        return a-3 if cut+6<=a<end else a
    out=bytearray();mapping=[]
    for op in ops:
        pc=start+len(out);assert pc==position(op.address)
        data=bytearray(bytes.fromhex('8d7f80')if op.address==cut else op.bytes)
        if op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL):
            assert op.operands[0].type==X86_OP_IMM
            dest=position(op.operands[0].imm);delta=dest-pc-op.size
            assert op.imm_size in[1,4]and -(1<<(8*op.imm_size-1))<=delta<(1<<(8*op.imm_size-1))
            data[op.imm_offset:op.imm_offset+op.imm_size]=delta.to_bytes(op.imm_size,'little',signed=True)
        mapping.append(dict(original_RVA=op.address,candidate_RVA=pc,original_bytes=op.bytes.hex(),candidate_bytes=data.hex()))
        out.extend(data)
    assert len(out)==526 and sum(o.size for o in md.disasm(out,start))==526
    put(OUT/'context-LEA/resident-helper-original.bin',raw)
    put(OUT/'context-LEA/staged-helper-compact.bin',bytes(out))
    emit('context-LEA/full-helper-manifest.json',dict(source_binding_sha256=sha(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json'),
        original_size=529,candidate_size=526,original_sha256=hashlib.sha256(raw).hexdigest(),candidate_sha256=hashlib.sha256(out).hexdigest(),
        PC_mapping=mapping,all_direct_relative_control_transfers_reencoded=True,CALL_next_anchor_before_cut_unchanged=True,
        full_helper_staged_normal_fast_domain_only=True,external_MM_calls_not_qualified=True,no_PE_ISO_VM_code_patch_or_admission=True))
    s=(ROOT/'prove_preparewrite_fast_r5_v56.py').read_text()
    s=s.replace("raw=bytes.fromhex(body['resident_bytes'])","raw=(OUT/'context-LEA/staged-helper-compact.bin').read_bytes()")
    s=s.replace("'PrepareWrite-r5-fast-normal-path-'","'PrepareWrite-compact-LEA-full-normal-path-'")
    s=s.replace("'PrepareWrite/fast-normal-r5-path-'","'context-LEA/full-normal-path-'")
    s=s.replace("'PrepareWrite/fast-normal-contract-r5.json'","'context-LEA/full-fast-normal-contract.json'")
    s=s.replace("source_binding_sha256=sha(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')", "candidate_manifest_sha256=sha(OUT/'context-LEA/full-helper-manifest.json'),source_binding_sha256=sha(ROOT/'performance-v55/selected-route-full-resident-binding-r2.json')")
    s=s.replace('Resident PrepareWrite same-page fast return:', 'Staged complete compact-LEA helper same-page fast return:')
    put(ROOT/'prove_context_LEA_full_v56.py',s.encode())
    s=(ROOT/'qualify_preparewrite_fast_v56.py').read_text()
    s=s.replace("'PrepareWrite/fast-normal-contract-r5.json'","'context-LEA/full-fast-normal-contract.json'")
    s=s.replace("u.mem_write(base+body['RVA'],bytes.fromhex(body['resident_bytes']))", "u.mem_write(base+body['RVA'],(OUT/'context-LEA/staged-helper-compact.bin').read_bytes())")
    s=s.replace('0x56fa570','0x56c07f11').replace("'PrepareWrite/fast-independent-byte-oracle.json'","'context-LEA/full-fast-independent-byte-oracle.json'")
    s=s.replace("resident_body_sha256=hashlib.sha256(bytes.fromhex(body['resident_bytes'])).hexdigest()", "staged_body_sha256=sha(OUT/'context-LEA/staged-helper-compact.bin')")
    s=s.replace('Resident PrepareWrite:256', 'Staged compact-LEA complete helper:256')
    put(ROOT/'qualify_context_LEA_full_v56.py',s.encode())
    print('Staged complete resident helper529->526 bytes; normal fast-domain proof/oracle prepared; no system code patched',flush=True)


if __name__=='__main__':main()
