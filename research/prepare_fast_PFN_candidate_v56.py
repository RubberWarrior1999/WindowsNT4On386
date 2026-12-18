"""Different active consumer of the existing aligned-PFN classification law.

Unlike PrepareWrite's live rejection state, this service restores EDX and kernel
FLAGS before normal/fallback exits. Only staged private code is generated.
"""
from v56_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86 import X86_OP_IMM

def main():
    p=pe((REF/'sources/ntoskrnl.exe').read_bytes());start=0xfa080;size=346;removed=0xfa17e
    original=p.get_data(start,size);assert p.get_data(removed,6)==bytes.fromhex('81e200f0ffff')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;ops=list(md.disasm(original,start));assert sum(o.size for o in ops)==size
    def position(a):return a-6 if removed+6<=a<start+size else removed if a==removed else a
    result=bytearray();mapping=[]
    for op in ops:
        if op.address==removed:assert op.size==6;continue
        newpc=start+len(result);assert newpc==position(op.address);raw=bytearray(op.bytes)
        if op.group(CS_GRP_JUMP)or op.group(CS_GRP_CALL):
            assert op.operands[0].type==X86_OP_IMM;destination=position(op.operands[0].imm);delta=destination-newpc-op.size
            assert op.imm_size in[1,4]and -(1<<(8*op.imm_size-1))<=delta<(1<<(8*op.imm_size-1))
            raw[op.imm_offset:op.imm_offset+op.imm_size]=int(delta).to_bytes(op.imm_size,'little',signed=True)
        mapping.append(dict(original_RVA=op.address,candidate_RVA=newpc,original_bytes=op.bytes.hex(),candidate_bytes=raw.hex()));result.extend(raw)
    assert len(result)==340 and sum(o.size for o in md.disasm(result,start))==340
    put(OUT/'fast-PFN/original-service.bin',original);put(OUT/'fast-PFN/candidate-service.bin',bytes(result))
    emit('fast-PFN/candidate-manifest.json',dict(source_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),reference_source_binding_sha256=sha(OUT/'private-fast-service/source-binding.json'),
        original_SHA256=hashlib.sha256(original).hexdigest(),candidate_SHA256=hashlib.sha256(result).hexdigest(),original_size=346,candidate_size=340,
        removed_RVA=removed,removed_bytes='81e200f0ffff',potential_code_bytes=6,PC_mapping=mapping,
        CALL_next_anchor_before_removed_window_unchanged=True,all_relative_branch_targets_reencoded_with_explicit_PC_mapping=True,
        existing_aligned_PFN_law_reused_as_hypothesis_not_admission=True,
        material_new_context='Active private service restores EDX and full entry kernel FLAGS before exits; previous PrepareWrite rejection flags/liveness domain is different',
        old_rejected_PrepareWrite_binary_variant_not_replayed=True,staged_only_not_loaded_or_integrated=True,
        debugger_intervention_NMI_fault_frontier_layout_consumers_and_lifetime_open=True))
    s=(ROOT/'prove_private_fast_service_v56.py').read_text()
    s=s.replace('def get_data(self,a,n):return p.get_data(a,n)',"""def get_data(self,a,n):
            candidate=(OUT/'fast-PFN/candidate-service.bin').read_bytes()
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)""")
    s=s.replace("'FastSvc-full-normal-'","'FastSvc-no-mask-normal-'").replace("'private-fast-service/full-normal-contract.json'","'fast-PFN/full-normal-contract.json'")
    s=s.replace('no_system_patch_or_new_candidate_admission=True','candidate_manifest_sha256=sha(OUT/\'fast-PFN/candidate-manifest.json\'),staged_not_loaded=True,no_system_patch_or_new_candidate_admission=True')
    s=s.replace('Actual private fast service:4 full normal paths','Staged no-mask service:4 full normal paths')
    put(ROOT/'prove_fast_PFN_candidate_v56.py',s.encode())
    a=(ROOT/'qualify_private_fast_service_v56.py').read_text().replace("'private-fast-service/full-normal-contract.json'","'fast-PFN/full-normal-contract.json'")
    a=a.replace('u.mem_write(base,p.get_memory_mapped_image())',"u.mem_write(base,p.get_memory_mapped_image());u.mem_write(base+0xfa080,(OUT/'fast-PFN/candidate-service.bin').read_bytes())")
    a=a.replace('0x56fa080','0x56fa081').replace("'private-fast-service/independent-byte-oracle.json'","'fast-PFN/independent-byte-oracle.json'")
    a=a.replace('Private fast service:512 full-function','Staged no-mask service:512 full-function')
    put(ROOT/'qualify_fast_PFN_candidate_v56.py',a.encode())
    print('Staged private fast PFN candidate340B:6 register-mask bytes removed, all branches mapped; canonical images untouched; normal comparison pending',flush=True)

if __name__=='__main__':main()
