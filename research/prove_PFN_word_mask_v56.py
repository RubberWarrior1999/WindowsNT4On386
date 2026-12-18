"""Close the existing PFN-mask arithmetic with an exact-value word operation; no system admission."""
from v56_common import *
from symbolic_native_v55 import State,execute,bv,valid_flags,REGS
from formal_guard_v56 import prove
import z3
from kernel_386_v14 import assemble

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());oldmeta=read(ROOT/'performance-v55/memory-range/aligned-PFN-opportunity-contract-r2.json')
    at=oldmeta['actual_prepare_write_mask_instructions'][0]['RVA']-2
    old=image.get_data(at,12);assert old==bytes.fromhex('89c82500f0ffff3d00000002')
    new=assemble('mov eax,ecx;and ax,0xf000;cmp eax,0x2000000;ret;',0x2000)
    assert new==bytes.fromhex('89c8662500f03d00000002c3')
    class Code:
        def __init__(self,raw,start):self.raw=raw;self.start=start
        def get_data(self,pc,n):return self.raw[pc-self.start:pc-self.start+n]
    s=State('PFNword');pre=z3.And(valid_flags(s),z3.UGE(s.r['esp'],bv(0x80010000)),z3.ULE(s.r['esp'],bv(0xffff0000)),(s.r['esp']&3)==0)
    a,_=execute(Code(old+b'\xc3',0x1000),0x1000,s);b,_=execute(Code(new,0x2000),0x2000,s);assert len(a)==len(b)==1;a=a[0];b=b[0]
    proof=prove('PFN-word-mask-plus-CMP-full-normal',pre,z3.Or(*[a.r[k]!=b.r[k]for k in REGS],a.flags!=b.flags,a.memory!=b.memory,a.return_pc!=b.return_pc))
    assert proof['accepted']
    x=z3.BitVec('PFN_value32',32);mask32=x&bv(0xfffff000);mask16=(x&bv(0xffff0000))|z3.ZeroExt(16,z3.Extract(15,0,x)&bv(0xf000,16))
    value=prove('PFN-word-mask-exact-value',z3.BoolVal(True),mask32!=mask16);assert value['accepted']
    sf_negative=prove('PFN-word-mask-intermediate-SF-negative',z3.BoolVal(True),(z3.Extract(31,31,mask32)==1)!=(z3.Extract(15,15,mask16)==1));assert sf_negative['status']=='COUNTEREXAMPLE'
    zf_negative=prove('PFN-word-mask-intermediate-ZF-negative',z3.BoolVal(True),(mask32==0)!=(z3.Extract(15,0,mask16)==0));assert zf_negative['status']=='COUNTEREXAMPLE'
    put(OUT/'PFN-word/original-block.bin',old+b'\xc3');put(OUT/'PFN-word/word-block.bin',new)
    emit('PFN-word/normal-contract.json',dict(source_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),source_RVA=at,
        original_block=old.hex(),alternative_block=new[:-1].hex(),normal_relation=proof,exact_value=value,
        intermediate_SF_counterexample=sf_negative,intermediate_ZF_counterexample=zf_negative,
        code_bytes_recoverable=1,boundary='After adjacent CMP, before existing JAE; synthetic RET only for block oracle',
        no_data_memory_access_added_or_removed=True,no_protection_checks_removed=True,
        cold_rejection_flags_after_CMP_preserved=True,all_subsequent_original_CFG_can_reuse_same_EAX_FLAGS=True,
        temporary_flags_mapping='After word AND: original SF=bit31(EAX), original ZF=(EAX==0); after next CMP full relation restored; AF undefined at both AND sites',
        TF_NMI_exception_code_fetch_and_code_consumer_continuity_not_admitted=True,
        PIT_not_yet_measured=True,not_a_kernel_binary_patch=True,new_system_admission=False))
    print('PFN word-mask: exact32-bit value and full relation afterCMP closed;1 byte; intermediate SF/ZF negatives retained; timing/continuity open')

if __name__=='__main__':main()
