"""Source-bound architectural access categories, not an executed fault certificate."""
from v55_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL
from capstone.x86 import X86_OP_MEM,X86_REG_EBP,X86_REG_ESP

def main():
    source=read(OUT/'native-complete-CFG-extents-r3.json');md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;functions=[]
    for row in source['rows']:
        records=[]
        for op in row['all_decoded_instructions']:
            i=next(md.disasm(bytes.fromhex(op['bytes']),op['RVA'],count=1));accesses=[]
            assert not i.group(CS_GRP_CALL),'External calls require their own boundaries'
            for n,o in enumerate(i.operands):
                if o.type!=X86_OP_MEM:continue
                segment=md.reg_name(o.mem.segment).upper()if o.mem.segment else'SS'if o.mem.base in[X86_REG_EBP,X86_REG_ESP]else'DS'
                accesses.append(dict(operand=n,explicit=True,segment=segment,bytes=o.size,
                    read=bool(o.access&1),write=bool(o.access&2),base=md.reg_name(o.mem.base),index=md.reg_name(o.mem.index),
                    displacement=o.mem.disp,possible_address_faults=['#SS(segment/limit)'if segment=='SS'else'#GP(segment/limit)','#PF(page)']))
            if i.mnemonic in['push','pushfd']:
                accesses.append(dict(explicit=False,segment='SS',address='entry-to-instruction ESP-4',bytes=4,read=False,write=True,possible_address_faults=['#SS(stack limit)','#PF(stack page)']))
            if i.mnemonic in['pop','popfd','ret']:
                accesses.append(dict(explicit=False,segment='SS',address='entry-to-instruction ESP',bytes=4,read=True,write=False,possible_address_faults=['#SS(stack limit)','#PF(stack page)']))
            if accesses or i.mnemonic=='cli':records.append(dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,
                accesses=accesses,privilege_fault='#GP if CPL>IOPL; excluded by the recorded CPL0 domain'if i.mnemonic=='cli'else None))
        functions.append(dict(name=row['kind'],source_RVA=row['RVA'],source_extent_sha256=row['sha256'],frontiers=records,
            no_direct_call_within_this_CFG=True,no_local_handler_registration_observed_in_these_bytes=True,
            caller_and_NT4_exception_dispatcher_not_composed=True))
    emit('native-architectural-access-frontiers.json',dict(source_extent_record_sha256=sha(OUT/'native-complete-CFG-extents-r3.json'),functions=functions,
        instruction_fetch_CS_checks_apply_in_addition=True,
        implicit_segment_is_not_logical_object_ownership=True,
        Compare64_target_uses_EBP_therefore_SS_by_default_even_though_target_is_data=True,
        flat_model_normal_proofs_do_not_certify_arbitrary_segment_register_substitution=True,
        address_fault_categories_not_exhaustive_CPU_fault_priority_or_microarchitecture_certificate=True,
        CPU_instruction_restart_not_whole_function_rollback=True,
        outer_SEH_debug_NMI_and_handler_context_effects_remain_separate=True,
        synthetic_fault_ROM_not_executed=True,
        architecture_sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/s02_03.htm',
          'https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_08.htm'],new_system_admission=False))
    print('Native access-frontier catalog:',len(functions),'functions;',sum(len(r['frontiers'])for r in functions),'memory/privilege instruction sites; no executed-fault claim')

if __name__=='__main__':main()
