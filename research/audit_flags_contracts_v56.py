"""Five-bit FLAGS laws plus source-bound blockers; no binary substitution admitted."""
from v56_common import *
from formal_guard_v56 import prove
import z3
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_REG_EAX

def main():
    f=z3.BitVec('FLAGS_entry',32);body=z3.BitVec('FLAGS_after_body',32);eax=z3.BitVec('EAX_entry',32)
    low=z3.BitVecVal(0xd5,32);restored=(body&~low)|(f&low)
    results=[]
    for name,pre,bad,expected in[
        ('SAHF-restores-exactly-five-arithmetic-flags',z3.BoolVal(True),(restored&low)!=(f&low),'PROVED_NONVACUOUS'),
        ('SAHF-does-not-restore-OF',z3.And((f&0x800)!=0,(body&0x800)==0),((restored^f)&0x800)!=0,'COUNTEREXAMPLE'),
        ('SAHF-after-CLI-does-not-restore-IF',z3.And((f&0x200)!=0,(body&0x200)==0),((restored^f)&0x200)!=0,'COUNTEREXAMPLE'),
        ('LAHF-overwrites-live-AH',z3.BoolVal(True),((eax&0xffff00ff)|((f&low)<<8))!=eax,'COUNTEREXAMPLE'),
        ('Low-five-and-unchanged-other-flags-suffice-for-flags-only',((body^f)&~low)==0,restored!=f,'PROVED_NONVACUOUS')]:
        r=prove(name,pre,bad);assert r['status']==expected;emit('FLAGS/'+name+'.json',r);results.append(r)
    original=read(ROOT/'performance-v55/native-complete-CFG-extents-r3.json');md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;bindings=[]
    for row in original['rows']:
        ops={r['RVA']:next(md.disasm(bytes.fromhex(r['bytes']),r['RVA'],count=1))for r in row['all_decoded_instructions']}
        saves=[i for i in ops.values()if i.mnemonic=='pushfd'];restores=[i for i in ops.values()if i.mnemonic=='popfd']
        if not saves:continue
        eax_sites=[]
        for i in ops.values():
            if i.address<=saves[0].address:continue
            rd,wr=i.regs_access()
            if X86_REG_EAX in rd or X86_REG_EAX in wr:eax_sites.append(dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str,reads_EAX=X86_REG_EAX in rd,writes_EAX=X86_REG_EAX in wr))
        bindings.append(dict(name=row['kind'],source_extent_sha256=row['sha256'],PUSHFD_RVAs=[i.address for i in saves],POPFD_RVAs=[i.address for i in restores],
            CLI_RVAs=[i.address for i in ops.values()if i.mnemonic=='cli'],EAX_sites_after_save=eax_sites,
            normal_contract_all_eight_GPR_including_AH_promised=True,
            simple_LAHF_SAHF_replacement_rejected_for_IF_restoration=True,
            AH_availability_needs_additional_dataflow_and_endpoint_preservation=True))
    assert len(bindings)==4
    method=ROOT.parent/'Windows31-RealMode/docs/FLAGS-FINAL-SUMMARY.md'
    emit('FLAGS/native-save-window-contracts.json',dict(time_UTC=utcnow(),bindings=bindings,abstract_laws=results,
        source_record_sha256=sha(ROOT/'performance-v55/native-complete-CFG-extents-r3.json'),
        method_source=dict(path=str(method),sha256=sha(method),only_method_reused=True),
        other_OS_binaries_offsets_certificates_or_timings_not_transferred=True,
        sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/LAHF.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/SAHF.htm'],
        stack_residual_exception_debug_and_IRQ_obligations_remain=True,no_new_binary_variant=True,new_admission=False))
    print('FLAGS:',len(results),'nonvacuous laws/negatives;',len(bindings),'native save windows bound; simple LAHF/SAHF substitution rejected by live IF')

if __name__=='__main__':main()
