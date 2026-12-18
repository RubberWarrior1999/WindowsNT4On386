"""Bind current canonical initializer CFGs/tables; historical v25 is not current."""
from v58_common import *
from kernel_386_v14 import assemble
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM


def parse_table(image,start):
    pages=[];rows=[];seen=set();pc=start
    while pc:
        assert pc not in seen and len(seen)<128;seen.add(pc)
        page,count,nxt=struct.unpack('<3I',image.get_data(pc,12));assert page&4095==0 and 0<count<1024
        records=[]
        for n in range(count):
            at=pc+12+n*24;rva,size,new,old=struct.unpack('<II8s8s',image.get_data(at,24));assert 0<size<=8
            assert page<=rva and rva+size<=page+4096
            row=dict(record_RVA=at,target_RVA=rva,size=size,replacement=new[:size].hex(),reference=old[:size].hex())
            records.append(row);rows.append(row)
        pages.append(dict(header_RVA=pc,page_RVA=page,count=count,next=nxt,record_end_RVA=pc+12+24*count))
        pc=nxt
    return dict(start_RVA=start,pages=pages,rows=rows)


def cfg(image,start):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;todo=[start];seen={};outside=[];calls=[]
    while todo:
        pc=todo.pop()
        if pc in seen:continue
        if not start<=pc<start+2048:outside.append(pc);continue
        assert len(seen)<512
        ins=next(md.disasm(image.get_data(pc,15),pc,count=1));raw=bytes(ins.bytes)
        seen[pc]=dict(RVA=pc,bytes=raw.hex(),asm=ins.mnemonic+' '+ins.op_str)
        if ins.group(CS_GRP_RET):continue
        if ins.group(CS_GRP_CALL):
            assert ins.operands[0].type==X86_OP_IMM
            target=ins.operands[0].imm;calls.append(dict(RVA=pc,target=target,CALLnext=target==pc+ins.size))
            todo.append(pc+ins.size);continue
        if ins.group(CS_GRP_JUMP):
            assert ins.operands[0].type==X86_OP_IMM;todo.append(ins.operands[0].imm)
            if ins.mnemonic!='jmp':todo.append(pc+ins.size)
            continue
        todo.append(pc+ins.size)
    assert all(c['CALLnext']for c in calls)
    return dict(entry_RVA=start,instructions=[seen[k]for k in sorted(seen)],calls=calls,outside=outside,
        max_instruction_end_RVA=max(r['RVA']+len(bytes.fromhex(r['bytes']))for r in seen.values()))


def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());historical_path=ROOT/'boolean-v25/full/ntoskrnl.exe.json'
    old=read(historical_path);expected=assemble(old['asm'],old['entry_rva']);actual=image.get_data(old['entry_rva'],len(expected))
    early=cfg(image,old['entry_rva']);late=cfg(image,old['late']['entry_rva'])
    assert all(pc==image.OPTIONAL_HEADER.AddressOfEntryPoint for pc in early['outside']),early['outside']
    assert not late['outside'],late['outside']
    early_table=parse_table(image,old['table_rva']);late_table=parse_table(image,old['late']['table_rva'])
    # Table addresses are also explicit LEA operands in actual current code.
    assert any(r['asm']=='lea esi, [ebx + '+hex(early_table['start_RVA'])+']'for r in early['instructions'])
    assert any(r['asm']=='lea esi, [ebx + '+hex(late_table['start_RVA'])+']'for r in late['instructions'])
    spin=[r for r in early['instructions']if r['asm']=='xchg dword ptr [ebp + 0x20], eax'];assert len(spin)==2
    blueprint_rows=[]
    for name in ['zero23','enter20']:
        bp_path=OUT/'candidate-manifests'/(name+'-PE-blueprint.json');bp=read(bp_path);buffer=bytearray(source.read_bytes())
        changed_code=[]
        for change in bp['R']:
            at=change['file_offset'];raw=bytes.fromhex(change['alternative']);assert len(raw)==change['bytes']
            buffer[at:at+len(raw)]=raw
            if change['kind']=='instructions':changed_code.append((change['RVA'],change['end_RVA']))
            else:
                assert change['kind']=='PE_checksum'and at<image.OPTIONAL_HEADER.SizeOfHeaders
                changed_code.append((at,at+len(raw)))
        assert hashlib.sha256(buffer).hexdigest()==bp['hypothetical_PE_sha256'];candidate=pe(bytes(buffer));assert candidate.verify_checksum()
        init_equal=all(candidate.get_data(r['RVA'],len(bytes.fromhex(r['bytes'])))==bytes.fromhex(r['bytes'])for c in [early,late]for r in c['instructions'])
        tables_equal=all(candidate.get_data(page['header_RVA'],page['record_end_RVA']-page['header_RVA'])==image.get_data(page['header_RVA'],page['record_end_RVA']-page['header_RVA'])for table in [early_table,late_table]for page in table['pages'])
        overlap=[r for table in [early_table,late_table]for r in table['rows']if any(r['target_RVA']<end and start<r['target_RVA']+r['size']for start,end in changed_code)]
        assert init_equal and tables_equal and not overlap
        blueprint_rows.append(dict(candidate=name,blueprint_sha256=sha(bp_path),hypothetical_PE_checksum_valid=True,
            current_early_late_initializer_code_identical=True,current_tables_identical=True,no_activation_write_overlaps_candidate_code_R=True))
    emit('initialization/current-canonical-code-tables-and-candidate-preservation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        canonical_kernel_sha256=sha(source),historical_manifest_sha256=sha(historical_path),
        historical_manifest_output_sha256=old['output_sha256'],historical_whole_image_matches_current=old['output_sha256']==sha(source),
        historical_early_asm_matches_current=expected==actual,
        historical_comparison_differences=[dict(RVA=old['entry_rva']+n,old=x,current=y)for n,(x,y)in enumerate(zip(expected,actual))if x!=y],
        actual_PE_entry_RVA=image.OPTIONAL_HEADER.AddressOfEntryPoint,early=early,late=late,
        early_table=early_table,late_table=late_table,early_transaction_lock_acquire_release=spin,candidates=blueprint_rows,
        actual_current_initializer_has_no_external_call_or_unknown_indirect_jump=True,
        early_tail_edges_are_explicit_original_PE_entry_continuations=True,
        no_Historical_v25_196byte_extent_used_as_current_complete_extent=True,
        ordinary_candidate_checksum_change_not_a_license_to_disable_integrity_checks=True,
        no_PE_written_or_loaded=True,no_CPU_OS_or_accepted_query_replay=True,no_admission=True))
    print('Current initializer code/table audit:',len(early['instructions']),'early instructions,',len(late['instructions']),'late;',
        len(early_table['rows']),'early records,',len(late_table['rows']),'late;zero23/ENTER code and table preservation pass',flush=True)


if __name__=='__main__':main()
