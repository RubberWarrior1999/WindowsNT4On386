"""Record what the native binding closes, and keep unresolved admission gates explicit."""
from v54_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_GRP_FPU

def main():
    folder=OUT/'native-caller-binding386-r1'
    q=struct.unpack('<4096I',(folder/'V54CNT.BIN').read_bytes())
    j=struct.unpack('<8192I',(folder/'V54NAT.BIN').read_bytes())
    assert q[0]==0x54a9da7a and q[2:4]==(0,0x54a9d00d) and q[6:10]==(8,8,2,0) and q[14]==8
    assert j[2:4]==(0,0x54a0d00d)
    p=pe((REF/'consumer-images/ddraw.dll').read_bytes());base=q[4]
    records=[]
    for i in range(8):
        r=q[1024+i*40:1064+i*40]
        assert r[0] in [1,4] and r[1] in [0x1b14a,0x1b17c]
        assert r[3]==r[4]==r[17] and r[7]==r[11]==40 and r[10]==r[14]==24
        assert (r[8],r[9]) in [(17,13),(41,17)] and r[8:10]==r[12:14]
        assert r[18]==(r[8]*3+3)&~3 and r[19:21]==(1,2) and r[21]
        assert r[15]==0xcc0020 and r[16]==base+0x1adaa
        returns=[x-base if base<=x<base+q[5] else x for x in r[23:23+r[22]]]
        assert returns[:4]==[0x1adaa,0x1beac,0x18174,0x1056f]
        assert not(r[3]<base+q[5] and r[3]+r[18]*r[9]>base)
        records.append(dict(phase=r[0],site=r[1],width=r[8],height=r[9],bits=r[10],pitch=r[18],
            native_pixel_pointer=r[3],previous_Lock_pointer=r[17],application_Unlock_completed=bool(r[19]),
            held_reference_return=r[20],surface_interface=r[21],caller_returns=returns,
            no_post_Unlock_application_access_inferred=True))
    # Actual data-table copy, not an inference from absence of literal pointers.
    assert p.get_data(0x19641,20).hex()=='be501615778b3b81c730010000b910000000f3a5'
    assert struct.unpack('<I',p.get_data(0x2166c,4))[0]==p.OPTIONAL_HEADER.ImageBase+0x17f9a
    assert p.get_data(0x10569,6).hex()=='ff9574feffff'
    filters=[]
    for n in range(3):
        previous,filter_pc,handler_pc=struct.unpack('<III',p.get_data(0x1f678+n*12,12))
        rva=filter_pc-p.OPTIONAL_HEADER.ImageBase
        assert p.get_data(rva,6)==bytes.fromhex('b801000000c3')
        filters.append(dict(scope_index=n,previous=previous,filter_RVA=rva,handler_RVA=handler_pc-p.OPTIONAL_HEADER.ImageBase,
            filter_is_constant_execute_handler=True,filter_does_not_read_arithmetic_flags=True))
    function=read(ROOT/'performance-v52/DDRAW-function-contract-r1.json')
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    floating=[]
    for r in function['instructions']:
        floating.extend(dict(RVA=r['rva'],asm=r['asm']) for op in md.disasm(bytes.fromhex(r['bytes']),r['rva']) if op.group(X86_GRP_FPU))
    emit('native-binding-and-consumers.json',dict(passed_binding=True,records=records,
        source_sha256=sha(REF/'consumer-images/ddraw.dll'),
        callback_chain=dict(public_Blt_RVA=0xf637,observed_indirect_call_RVA=0x10569,
            slot_expression='[Blt_frame_EBP-0x18C]',slot_sources=['[[frame-0x58]+0x40]+0xCC','[[frame-0x58]+0x40]+0x14C'],
            default_HEL_table_RVA=0x21650,table_bytes=64,table_Blt_member_RVA=0x2166c,default_Blt_callback_RVA=0x17f9a,
            initialization_copy_RVA=0x19641,copy_destination_offset=0x130,derived_Blt_member_offset=0x14c,
            table_copy_is_data_not_instruction_template=True,
            complete_writer_closure_for_mutable_table_and_device_copies=False,
            observed_target_does_not_prove_future_slot_stability=True),
        native_public_Blt_SEH_filters=filters,
        recovery_assessment=dict(no_new_native_data_access_inside_windows=True,
            native_buffer_fault_at_same_suffix_access_has_equal_context_if_common_prefix_and_consumers_preserved=True,
            inference_is_conditional_not_native_fault_injection=True,
            native_protection_error_87_and_ignored_LPSURFACE_preserved=True,
            native_lost_surface_reallocation_or_permissions_recovery_not_certified=True),
        x87=dict(scope='732-instruction preserved function only',instructions=floating,
            static_absence_not_global_graphics_frequency=True),
        proof_and_timing_certificates_reused_without_rerun=True,
        consumers_unknown_are_not_reclassified_as_intentional_readers=True,
        system_admission=False,system_integration=False))
    for site,frontier in [(0x1b14a,0x1b152),(0x1b17c,0x1b181)]:
        emit(f'individual-admission-{site:x}.json',dict(site=site,status='NOT_ADMITTED',
            modified_representation_bytes=[site,site+3],common_frontier=frontier,
            closed=['Local eight-GPR/six-final-flag arithmetic certificate reused',
                'Actual code TF/breakpoints and owned-memory fault/retry certificates reused',
                'Native API argument binding and retained surface identity observed',
                'No new data/stack access in the changed arithmetic window',
                'Default HEL data-table copy and direct helper chain identified'],
            pending=['Complete classification of necessary computed/code-copy consumers in deployment domain',
                'All initialization/update paths of mutable callback slots and device copies',
                'Native-provider recovery scope beyond the demonstrated owned-memory and documented API contracts',
                'Individual API effect/uncertainty (joint component saving is not an individual API certificate)'],
            experimental_system_image_created=False,trial_COW_not_system_integration=True))
    print('Eight live bindings checked; HEL data-table copy and SEH identified; admission remains open; x87 sites',len(floating),flush=True)

if __name__=='__main__':main()
