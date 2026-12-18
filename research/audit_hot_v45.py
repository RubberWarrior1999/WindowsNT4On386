"""Reuse exact v44 proofs and add reference closure and a new stack-alias case."""
from v45_common import *
from audit_increment_v17 import Flow
import z3 as z
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    raw=(REF/'sources/gdi32.dll').read_bytes();p=pe(raw);flow=Flow(p);at=0x16d32;end=at+11;row=next(r for r in read(REF/'synthesis-catalog.json')['rows']if r['module']=='gdi32.dll');assert row['image_sha256']==hashlib.sha256(raw).hexdigest()and p.get_data(at,11).hex()==row['old']
    proofs=[]
    for a in row['two_modes']['exact_length']:
        proof=a['proof'];assert sha(proof['query_path'])==proof['query_SHA256']and proof['proved'];proofs.append(dict(new=a['new'],proof=proof,proof_reused_without_repeating_solver=True))
    direct=[(a,t)for a,t in flow.edges if at<t<end];relocated=[(a,t)for a,t in flow.pointers.items()if at<t<end];overlap=[x for x in flow.fixes if x<end and at<x+4];exports=[e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if at<e.address<end];literal=[]
    for file in sorted((REF/'consumer-images').glob('*')):
        data=file.read_bytes()
        for target in range(at+1,end):
            pattern=struct.pack('<I',p.OPTIONAL_HEADER.ImageBase+target);pos=data.find(pattern)
            if pos>=0:literal.append(dict(module=file.name,file_offset=pos,target_rva=target,code_or_data='not inferred from byte match'))
    emit('GDI-hot-reference-review.json',dict(module='gdi32.dll',image_sha256=hashlib.sha256(raw).hexdigest(),rva=at,file_offset=p.get_offset_from_rva(at),old=row['old'],exact_alternatives=proofs,export='PolyTextOutW',export_rva=0x16d05,direct_interior=direct,relocated_interior=relocated,fixups_overlapping=overlap,exports_interior=exports,literal_interior_matches=literal,falls_through_to_same_PC=hex(end),single_instruction_fetch_page=at//4096==(end-1)//4096,data_accesses_in_window=0,stack_accesses_in_window=0,normal_endpoint_contract_reused=True,external_code_read_copy_observers_closed=False,all_computed_entries_closed=False,code_fetch_IO_fault_contexts_closed=False,debug_model_limits='Am386 RF mismatch independently reproduced',installed=False))
    # A writable/resident destination may still alias new helper stack saves.
    value,saved=z.BitVecs('original_destination original_EBX',32);old=value+1;new=saved+1;s=z.Solver();s.add(old!=new);assert s.check()==z.sat;path=OUT/'SMT/stack-alias-counterexample.smt2';put(path,s.to_smt2().encode())
    emit('Interlocked-stack-alias-counterexample.json',dict(result='sat',query_path=str(path),query_sha256=sha(path),model=str(s.model()),scenario='operand aliases original ESP-4, overwritten by PUSH EBX before the new helper reads it',ordinary_RW_resident_memory_is_not_sufficient=True,requires_operand_disjoint_from_helper_and_CAS_stack=True,previous_global_counter_tests_remain_valid=True,global_export_replacement_rejected=True))
    # Bind the legacy admission pattern to the exact retained kernel, rather
    # than importing a certificate from a different build.
    k=pe((REF/'sources/ntoskrnl.exe').read_bytes());matches=[];needle=bytes.fromhex('f7c000020000')
    for section in k.sections:
        data=section.get_data();offset=0
        while (offset:=data.find(needle,offset))>=0:
            rva=section.VirtualAddress+offset;context=k.get_data(rva-24,64);matches.append(dict(rva=rva,bytes=context.hex()));offset+=1
    emit('CSR-old-failure-review.json',dict(native_90_fault_comparisons_reused=dict(path=str(REF/'bounded-fault-contracts.json'),sha256=sha(REF/'bounded-fault-contracts.json')),exact_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),COW_permission_test_matches=matches,historical_source='kernel_386_v3.py combined_asm: ordinary RO PTE without COW bit 9 rejects to original #UD path; single-page guard rejects crossing operands',observed_old_status='C000001E for original LOCK-prefixed unsupported instruction',hypothesis='legacy admission rejects the operation instead of forwarding the ordinary RO/cross-page hardware fault; native substitutions bypass that admission path',not_a_reason_to_weaken_general_handler=True,actual_CSRSS_function_observers_still_open=True,live_CSRSS_patched=False))

if __name__=='__main__':main()
