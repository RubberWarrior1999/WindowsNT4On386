"""Keep native route/shared JMP PCs fixed; create a bounded isolated4B island."""
from v58_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM

def selected_trace(raw,start=0xf731d):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;pc=start;rows=[];seen=set()
    while start<=pc<start+len(raw):
        assert pc not in seen;seen.add(pc);i=next(md.disasm(raw[pc-start:],pc,count=1))
        row=dict(RVA=pc,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)
        if i.group(CS_GRP_JUMP):
            assert i.mnemonic=='jmp'and i.operands[0].type==X86_OP_IMM;row['target']=i.operands[0].imm;pc=i.operands[0].imm
        else:pc+=i.size
        rows.append(row)
    return rows

def main():
    root=OUT/'atomic-FLAG-gap4';proof=read(OUT/'atomic-FLAG-merge/normal-contract.json');assert proof['passed']
    entries=[];md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    for source_name,result_name in [('flags-selected87.bin','flags-gap4-selected87.bin'),('EA-plus-flags-selected87.bin','EA-flags-gap4-selected87.bin')]:
        source=(OUT/'atomic-FLAG-merge'/source_name).read_bytes();at=0xf7356-0xf731d;assert source[at:at+16].hex()==proof['same_size_candidate']
        assert source[at+16:at+20]==bytes.fromhex('619deb05')
        result=source[:at]+bytes.fromhex(proof['compact_candidate'])+bytes.fromhex('619deb09')+source[at+16:]
        assert len(result)==87 and result[0xf7366-0xf731d:]==source[0xf7366-0xf731d:]
        before=selected_trace(source);after=selected_trace(result);assert len(before)==len(after)
        # Same semantic instruction sequence and call PCs. Only short JMP's
        # displacement changes; it still selects the same shared continuation.
        for a,b in zip(before,after):
            ai=next(md.disasm(bytes.fromhex(a['bytes']),a['RVA']));bi=next(md.disasm(bytes.fromhex(b['bytes']),b['RVA']))
            assert ai.mnemonic==bi.mnemonic
            if ai.group(CS_GRP_JUMP):assert a['target']==b['target']
            else:assert ai.op_str==bi.op_str
            if ai.group(CS_GRP_CALL):assert ai.address==bi.address and ai.bytes==bi.bytes
        assert not any(0xf7366<=r['RVA']<0xf736a for r in after)
        path=root/result_name;put(path,result)
        entries.append(dict(source=source_name,source_sha256=sha(OUT/'atomic-FLAG-merge'/source_name),candidate=result_name,candidate_sha256=sha(path),
            selected_before=before,selected_after=after,isolated_gap_RVA=[0xf7366,0xf736a],old_gap_bytes_retained_unchanged='619deb05',
            native_POPAD_POPFD_XADD_RVAs=[0xf736a,0xf736b,0xf736c],native_bytes_unchanged=source[77:82]==result[77:82],shared_JMP_PC_unchanged=0xf736f))
    emit('atomic-FLAG-gap4/layout-and-semantic-transfer.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),rows=entries,
        accepted_normal_proof_sha256=sha(OUT/'atomic-FLAG-merge/normal-contract.json'),solver_replays=0,
        explanation='Replace same16B FLAGS merge by compact12B + POPAD + POPFD + shortJMP9. Former POPAD/POPFD/JMP5 bytes are now skipped. Existing native entryF736A, XADDF736C, sharedE9F736F and everyCALL/return spill remain unchanged.',
        difference_from_contiguous_compact83='87B address span retained;4B isolated unreachable island before unchanged native route, rather than shifting native/shared suffix4B earlier.',
        normal_CFG_transfer_only_not_universal_external_reference_or_exception_certificate=True,
        potential_isolated_space_bytes=4,actual_PE_reused_bytes=0,no_PE_written_or_admitted=True))
    print('Gap4 layout derived:87B span,4B isolated, native/shared suffix and both CALLs fixed; no solver replay')

if __name__=='__main__':main()
