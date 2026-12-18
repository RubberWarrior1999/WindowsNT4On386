"""Derive complete instruction extents from CFG, including RET imm16 operands."""
from v55_common import *
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86 import X86_OP_IMM
from native_fault_rom_v55 import BODIES

def main():
    disk=pe((REF/'sources/ntoskrnl.exe').read_bytes());stock=pe((OUT/'original-sources/ntoskrnl.exe').read_bytes())
    folder=OUT/'selected-route-steady386-r2/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[]
    payload=(OUT/'native-fault-ROM-payload.bin').read_bytes();rom=(OUT/'native-fault-ROM-template/roms/machines/asus386/ASUS_ISA-386C_BIOS.bin').read_bytes()
    prior=read(OUT/'selected-route-full-resident-binding-r2.json')
    for key,(address,start,copied)in BODIES.items():
        todo=[start];seen={}
        while todo:
            pc=todo.pop()
            if pc in seen:continue
            assert start<=pc<start+128
            i=next(md.disasm(disk.get_data(pc,15),pc,count=1));seen[pc]=i
            if i.group(CS_GRP_RET):continue
            if i.group(CS_GRP_JUMP):
                assert i.operands[0].type==X86_OP_IMM;todo.append(i.operands[0].imm)
                if i.mnemonic=='jmp':continue
            todo.append(pc+i.size)
        end=max(i.address+i.size for i in seen.values());size=end-start
        expected=stock.get_data(start,size);installed=disk.get_data(start,size);resident=cap.read(0x80100000+start,size)
        assert expected==installed==resident
        private=payload[address-0x10000:address-0x10000+size]
        rombytes=rom[0x1000+address-0x10000:0x1000+address-0x10000+size]
        assert private==rombytes==expected
        old=next(r for r in prior['full_selected_body_bindings']if r['RVA']==start)
        rows.append(dict(kind=key,RVA=start,exclusive_end_RVA=end,complete_CFG_extent_bytes=size,
            bytes_hex=expected.hex(),source_disk_resident_equal=True,sha256=hashlib.sha256(expected).hexdigest(),
            all_decoded_instructions=[dict(RVA=pc,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for pc,i in sorted(seen.items())],
            previous_r2_span_bytes=old['bytes'],previous_span_covers_complete_instructions=old['bytes']>=size,
            private_fault_ROM_copied_prefix_bytes=copied,actual_ROM_complete_extent_equal=True,
            zero_initialized_tail_matches_source_operand_not_a_new_instruction=key=='push'and copied<size))
    push=next(r for r in rows if r['kind']=='push');assert push['complete_CFG_extent_bytes']==15
    proof=read(OUT/'native-contracts/ExInterlockedPushEntrySList-UP-normal.json')
    assert any(i['bytes']=='c20400'for i in proof['instructions'])
    emit('native-complete-CFG-extents-r3.json',dict(time_UTC=utcnow(),source_RAM_sha256=sha(ram),
        supersedes_extent_completeness_claim_only='selected-route-full-resident-binding-r2.json',rows=rows,
        correction='Prior Push snapshot span14 omitted final zero byte of RET imm16. New full15-byte source/disk/resident comparison closes it. Earlier origin span13 also truncated RET operands.',
        normal_symbolic_contract_decoded_full_RET_imm16=True,independent_normal_oracle_used_full_mapped_image=True,
        private_ROM_full_push_instruction_qualified_from_actual_payload_and_ROM=True,
        no_accepted_functional_tests_replayed=True,no_system_candidate_admitted=True))
    print('Complete CFG extents verified:',[(r['kind'],r['complete_CFG_extent_bytes'])for r in rows],'; Push final RET operand bound in RAM and ROM')

if __name__=='__main__':main()
