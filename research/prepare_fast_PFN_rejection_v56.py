from v56_common import *

def main():
    decoder=(ROOT/'symbolic_scalar_prefix_v56.py').read_text();old="""s=pending.pop()
        if z3.is_false""";new="""s=pending.pop()
        if s.pc==0xf9f60:
            s.fallback_frontier=s.pc;finished.append(s);continue
        if z3.is_false""";assert old in decoder
    put(ROOT/'symbolic_private_reject_v56.py',decoder.replace(old,new).encode())
    source=(ROOT/'prove_private_fast_service_v56.py').read_text().replace('import symbolic_scalar_prefix_v56 as e','import symbolic_private_reject_v56 as e')
    source=source.replace("z3.ULT(pfn,0x2000000),z3.Or(z3.ULT(pfn,0xa0000),z3.UGE(pfn,0x100000))", "z3.Or(z3.UGE(pfn,0x2000000),z3.And(z3.UGE(pfn,0xa0000),z3.ULT(pfn,0x100000)))")
    source=source.replace('len(paths)==4','len(paths)==1 and all(o.fallback_frontier==0xf9f60 for o in paths)')
    source=source.replace("expected=dict(s.r,eax=old,esp=sp+20);spec=fast_store(s.memory,ptr,z3.If(cmp==old,desired,old),4)\n    spec=fast_store(spec,frame+0x70,userflags&e.bv(~1),4)", "expected=dict(s.r);spec=s.memory")
    source=source.replace("out.return_pc!=region_load(s.memory,sp,4)","out.return_pc is not None")
    source=source.replace("'FastSvc-intra-'","'FastSvc-reject-intra-'").replace("'FastSvc-cross-'","'FastSvc-reject-cross-'")
    source=source.replace("'FastSvc-full-normal-'","'FastSvc-reject-reference-'").replace("'private-fast-service/full-normal-contract.json'","'fast-PFN/rejection-reference-contract.json'")
    source=source.replace('full_function_from_FA080_to_RET16=True','full_prefix_FA080_to_native_F9F60=True')
    source=source.replace('comparison_failure_still_writes_old=True','target_not_accessed_before_PFN_rejection=True').replace('saved_user_CF_cleared_but_other_user_bits_preserved=True','saved_user_FLAGS_unchanged=True')
    source=source.replace('in allowed PFN ranges','with rejected PFN range')
    source=source.replace('Actual private fast service:4 full normal paths from entry toRET16; all GPR/FLAGS/stack/trap/target and write-on-failure closed in warm domain','Reference service:two new rejected-PFN paths closed to native fallback; no target/trap changes and all entry registers/FLAGS restored')
    put(ROOT/'prove_fast_PFN_rejection_reference_v56.py',source.encode())
    candidate=source.replace('def get_data(self,a,n):return p.get_data(a,n)',"""def get_data(self,a,n):
            candidate=(OUT/'fast-PFN/candidate-service.bin').read_bytes()
            if 0xfa080<=a<0xfa080+len(candidate):return candidate[a-0xfa080:a-0xfa080+n]
            return p.get_data(a,n)""")
    candidate=candidate.replace("'FastSvc-reject-reference-'","'FastSvc-reject-candidate-'").replace('rejection-reference-contract.json','rejection-candidate-contract.json').replace('Reference service:two new','Staged candidate:two new')
    put(ROOT/'prove_fast_PFN_rejection_candidate_v56.py',candidate.encode())
    oracle=(ROOT/'qualify_private_fast_service_v56.py').read_text().replace('def main():','def exercise(variant):')
    oracle=oracle.replace("'private-fast-service/full-normal-contract.json'","'fast-PFN/rejection-'+variant+'-contract.json'").replace("assert len(proof['paths'])==4","assert len(proof['paths'])==1")
    oracle=oracle.replace('u.mem_write(base,p.get_memory_mapped_image())',"u.mem_write(base,p.get_memory_mapped_image())\n    if variant=='candidate':u.mem_write(base+0xfa080,(OUT/'fast-PFN/candidate-service.bin').read_bytes())")
    oracle=oracle.replace('0x56fa080','0x56fa082').replace('range(512)','range(256)').replace('[0,0x1000,0x9f000,0x100000,0x1fff000][n%5]','[0xa0000,0xff000,0x2000000,0xfffff000][n%4]')
    oracle=oracle.replace('u.emu_start(base+0xfa080,stop,count=140)','u.emu_start(base+0xfa080,base+0xf9f60,count=140)').replace('u.reg_read(U.UC_X86_REG_EIP)==stop','u.reg_read(U.UC_X86_REG_EIP)==base+0xf9f60')
    oracle=oracle.replace('expected=dict(state,eax=old,esp=sp+20)','expected=dict(state)').replace("struct.pack('<I',desired if success else old)","struct.pack('<I',old)")
    oracle=oracle.replace("        struct.pack_into('<I',before_frame,0x70,userflags&~1)\n",'')
    oldline="target_events=[e for e in events if e[1]==ptr];assert sum(e[0]==UC_MEM_WRITE for e in target_events)==1 and len(target_events)==2 and all(not e[3]for e in target_events)"
    assert oldline in oracle;oracle=oracle.replace(oldline,"target_events=[e for e in events if e[1]==ptr];assert not target_events")
    oracle=oracle.replace("assert all(stack<=a<stack+4096 or a==ptr or a==frame+0x70 for access,a,size,IF in events if access==UC_MEM_WRITE)","assert all(stack<=a<stack+4096 for access,a,size,IF in events if access==UC_MEM_WRITE)")
    oracle=oracle.replace("counts['target_reads']+=1;counts['target_writes']+=1","counts['target_reads']+=0;counts['target_writes']+=0")
    oracle=oracle.replace("'private-fast-service/independent-byte-oracle.json'","'fast-PFN/rejection-'+variant+'-byte-oracle.json'").replace('cases=512','cases=256')
    oracle=oracle.replace('full_function_actual_source_from_entry_toRET16=True','full_prefix_to_native_fallback_not_executed=True').replace('failure_write_old_observed=True','no_target_access_observed=True').replace('saved_user_CF_cleared','saved_user_FLAGS_unchanged')
    oracle=oracle.replace("print('Private fast service:512 full-function byte states passed; kernel FLAGS restored, saved userCF cleared, target written once on success and failure',flush=True)","print('Rejected-PFN prefix',variant,':256 byte states passed to native fallback; all GPR/FLAGS/frame/target preserved',flush=True)")
    oracle=oracle.replace("if __name__=='__main__':main()", """if __name__=='__main__':
    exercise('reference');exercise('candidate')
    emit('fast-PFN/rejection-pair-summary.json',dict(paired_cases=256,code_invocations=512,
        reference_sha256=sha(OUT/'fast-PFN/rejection-reference-byte-oracle.json'),candidate_sha256=sha(OUT/'fast-PFN/rejection-candidate-byte-oracle.json'),
        new_rejected_domain_not_replay_of_accepted_valid_PFN_states=True,native_fallback_not_stubbed_or_executed=True))""")
    oracle=oracle.replace("OUT/'fast-PFN/rejection-'+variant+'-contract.json'","OUT/('fast-PFN/rejection-'+variant+'-contract.json')")
    oracle=oracle.replace('counts=dict(success=0,failure=0,','counts=dict(input_comparand_equal=0,input_comparand_unequal=0,').replace("counts['success'if success else'failure']","counts['input_comparand_equal'if success else'input_comparand_unequal']")
    oracle=oracle.replace('atomic_worker_target_accesses_under_IF0=True','no_atomic_target_work_before_fallback=True')
    put(ROOT/'qualify_fast_PFN_rejection_v56.py',oracle.encode())
    emit('fast-PFN/rejection-method.json',dict(new_domain='PDE/PTE user writable but PFN in VGA hole or>=32MiB',
        stop_at_native_F9F60_before_callee=True,accepted_valid_PFN_proofs_reused_not_replayed=True,
        candidate_and_reference_share_identical_rejection_domain_injectivity_proofs=True,
        no_fault_or_debug_or_lifetime_admission=True))
    print('New PFN rejection-domain proofs and paired byte bank prepared; no original valid-domain replay',flush=True)

if __name__=='__main__':main()
