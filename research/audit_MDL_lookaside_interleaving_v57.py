"""Original IoFreeMdl branch/read ordering under an explicit two-context schedule."""
from v57_common import *
from formal_guard_v57 import prove
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn import x86_const as U
import z3


def main():
    source=REF/'sources/ntoskrnl.exe';image=pe(source.read_bytes());base=image.OPTIONAL_HEADER.ImageBase;head=0x8014f290;stop=0x91000000;entry=base+0x12242;pushcall=base+0x12293;callback=base+0x1227f
    emit('MDL/lookaside-interleaving-plan.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),kernel_sha256=sha(source),
        hypothesis='A compare outside the native CLI-held push need not enforce a hard maximum across two invocations',
        exact_original_IoFreeMdl_and_selected_original_UP_SListPush_bytes=True,
        schedule='Two distinct owned small MDLs; each observes depth3<maximum4 and pauses before push; complete second then first',
        conditional_scheduler_contract='Each context may be paused at an IF1 instruction boundary before native push; all GPR/EFLAGS restored on resume. No claim of observed NT4 scheduler delivery or provider allocation ownership.',
        sequential_control_stops_before_real_opaque_pool_callback=True,old_MDL_chain_and_native_SList_campaigns_not_replayed=True,
        no_new_kernel_variant_no_performance_or_admission_claim=True))
    d=z3.BitVec('MDLDepthBefore57',32);maximum=z3.BitVec('MDLMaxDepth57',32)
    negative=prove('MDL57-lookaside-max-not-hard-two-accepted-checks',z3.And(maximum==4,d==3),z3.UGT(d+2,maximum));assert negative['status']=='COUNTEREXAMPLE'
    emit('MDL/lookaside-maximum-counterexample.json',negative)
    regs=['eax','ecx','edx','ebx','esp','ebp','esi','edi'];u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(base,(image.OPTIONAL_HEADER.SizeOfImage+4095)&~4095);u.mem_write(base,image.get_memory_mapped_image())
    binding=read(OUT/'context-profile386-r1-fresh-route-binding-r2.json');selected=next(r for r in binding['records']if r['name']=='ExInterlockedPushEntrySList');assert selected['resident_instruction_bytes']=='e933000000'
    u.mem_write(base+0x3e344,bytes.fromhex(selected['resident_instruction_bytes']))
    for a,n in [(0x90000000,8192),(0xa0000000,0x5000),(stop,4096)]:u.mem_map(a,n)
    stops=set();halted=[]
    def hook(u,address,size,user):
        if address in stops:halted.append(address);u.emu_stop()
    u.hook_add(UC_HOOK_CODE,hook)
    def get():return dict(registers={r:u.reg_read(getattr(U,'UC_X86_REG_'+r.upper()))for r in regs},FLAGS=u.reg_read(U.UC_X86_REG_EFLAGS),EIP=u.reg_read(U.UC_X86_REG_EIP))
    def setctx(ctx):
        for r,v in ctx['registers'].items():u.reg_write(getattr(U,'UC_X86_REG_'+r.upper()),v)
        u.reg_write(U.UC_X86_REG_EFLAGS,ctx['FLAGS'])
    def run(ctx,at,where):
        nonlocal stops
        setctx(ctx);stops=set(where);halted.clear();u.emu_start(at,0,count=150);assert len(halted)==1;return get()
    def initial(thread,seed):
        sp=0x90000800+thread*4096;pointer=0xa0000000+thread*4096
        u.mem_write(sp,struct.pack('<2I',stop,pointer));u.mem_write(pointer,b'\x00'*120);u.mem_write(pointer+6,struct.pack('<H',8))
        return dict(registers={r:(sp if r=='esp'else(seed+index*0x11111111)&0xffffffff)for index,r in enumerate(regs)},FLAGS=0x202),pointer
    def reset():
        u.mem_write(0x90000000,b'\xa5'*8192);u.mem_write(head,b'\0'*80);u.mem_write(head,struct.pack('<IHHH',0xa0002000,3,0,4));u.mem_write(head+0x2c,struct.pack('<I',0));u.mem_write(head+0x30,struct.pack('<I',120))
        for a,nxt in [(0xa0002000,0xa0003000),(0xa0003000,0xa0004000),(0xa0004000,0)]:u.mem_write(a,struct.pack('<I',nxt))
    def list_state():
        first,depth=struct.unpack('<2I',u.mem_read(head,8));nodes=[];p=first
        while p:
            assert len(nodes)<8 and p not in nodes;nodes.append(p);p=struct.unpack('<I',u.mem_read(p,4))[0]
        return dict(head=first,depth=depth,maximum=struct.unpack('<H',u.mem_read(head+8,2))[0],nodes=nodes,total_frees=struct.unpack('<I',u.mem_read(head+0x14,4))[0])
    reset();a,pa=initial(0,0x13579bdf);b,pb=initial(1,0x2468ace0);paused_a=run(a,entry,[pushcall]);paused_b=run(b,entry,[pushcall]);before=list_state()
    assert before['depth']==3 and paused_a['FLAGS']&0x200 and paused_b['FLAGS']&0x200
    end_b=run(paused_b,pushcall,[stop]);after_b=list_state();end_a=run(paused_a,pushcall,[stop]);after_a=list_state()
    assert after_b['depth']==4 and after_a['depth']==5 and after_a['maximum']==4 and after_a['nodes']==[pa,pb,0xa0002000,0xa0003000,0xa0004000]
    assert end_a['registers']['esp']==a['registers']['esp']+8 and end_b['registers']['esp']==b['registers']['esp']+8 and end_a['FLAGS']&0x200 and end_b['FLAGS']&0x200
    reset();c,pc=initial(0,0x3579bdf1);dctx,pd=initial(1,0x468ace02);end_c=run(c,entry,[stop]);control_before_second=list_state();second=run(dctx,entry,[pushcall,callback]);control_after=list_state()
    assert second['EIP']==callback and control_before_second['depth']==control_after['depth']==4
    emit('MDL/lookaside-interleaving-byte-result.json',dict(time_UTC=utcnow(),plan_sha256=sha(OUT/'MDL/lookaside-interleaving-plan.json'),
        selected_UP_jump_binding_sha256=sha(OUT/'context-profile386-r1-fresh-route-binding-r2.json'),two_distinct_owned_descriptors=[pa,pb],
        paused_contexts=[paused_a,paused_b],state_before=before,state_after_second=after_b,state_after_first=after_a,final_contexts=[end_a,end_b],
        sequential_control=dict(state_after_first=control_before_second,second_context_stopped_before_callback=second,state_after=control_after,opaque_pool_callback_not_executed=True),
        predeclared_checks_passed=True,original_list_integrity_and_unique_nodes_preserved=True,
        maximum_field_is_not_a_hard_concurrent_depth_invariant_in_this_schedule=True,
        not_a_baseline_corruption_or_atomic_push_failure=True,
        does_not_prove_8bit_or16bit_depth_bound_safe_for_all_original_callers=True,
        no_real_NT4_scheduling_provider_allocation_or_IRQ_delivery_certificate=True,no_CPU_timing_or_system_modification=True))
    print('Original IoFreeMdl two-context schedule:depth3→4→5 with max4;5unique nodes intact. Sequential second free reaches opaque callback at depth4. No native scheduler or allocator certificate.',flush=True)


if __name__=='__main__':main()
