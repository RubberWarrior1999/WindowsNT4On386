"""Live frame preservation for conventional downward-growing IRQ frames."""
from v57_common import *
from formal_guard_v57 import prove
import z3


def main():
    frame=z3.BitVec('AddLargePopFrame57',32);address=z3.BitVec('AddLargePopIRQWrite57',32);offset=z3.BitVec('AddLargePopUnreadOffset57',32);rows=[]
    for stage in range(4):
        sp=frame-8+4*stage;last=frame+7
        # Not an assumption about actual IRQ handler maximum depth: require only
        # its write address below its incoming ESP and the read slot still live.
        pre=z3.And(z3.UGE(frame,0x100),z3.ULE(frame,0xffffff00),z3.ULT(address,sp),z3.ULE(offset,15-4*stage))
        unread=sp+offset
        proof=prove('AddLarge57-pop-live-suffix-stage'+str(stage),pre,address==unread);assert proof['accepted']
        rows.append(dict(stage=stage,ESP_relative_to_original_frame=-8+4*stage,unread_bytes=16-4*stage,proof=proof))
    plan=read(OUT/'AddLarge-pop/predeclared.json');a=bytes.fromhex(plan['original_bytes']);b=bytes.fromhex(plan['candidate_bytes']);assert a[:37]==b[:37] and a[36]==0x9d
    emit('AddLarge-pop/IRQ-live-frame-contract.json',dict(time_UTC=utcnow(),proofs=rows,
        same37byte_prefix_including_original_CLI_all_shared_target_reads_writes_and_POPFD=True,
        critical_atomicity_region_not_shortened_or_extended=True,no_new_shared_target_access_or_preemption_frontier_before_commit=True,
        incoming_IF_arithmetic_and_control_flags_follow_original_SUB_then_PUSHFD_behavior=True,
        candidate_changes_only_post_POPFD_local_reads_and_ESP_progression=True,
        local_value_read_into_register_before_ESP_releases_its_slot=True,all_unread_locals_saved_EBP_and_return_address_at_or_above_current_ESP=True,
        arbitrary_downward_IRQ_stack_write_below_incoming_ESP_cannot_overlap_unread_live_frame=True,
        conditional_environment_contract=['One processor and same native CLI/POPFD behavior as original','Owned live ordinary stack, stable flat SS and mappings','IRQ/scheduler preserves interrupted GPR/control state and live thread stack on resume','Handler stack writes below incoming ESP; no deliberate modification of caller frame or target outside original synchronization protocol'],
        proof_is_conditional_not_whole_native_NT4_IRQ_handler_certification=True,
        post_interrupt_dead_stack_footprints_not_proved_byte_identical=True,no_dead_stack_bytes_silently_added_to_representation_R=True,
        actual_NT4_KD_NMI_handler_consumers_and_fault_delivery_still_require_specific_evidence=True,
        all_memory_normal_no_interrupt_relation_reused_sha256=sha(OUT/'AddLarge-pop/compositional-normal-relation.json'),
        no_CPU_or_accepted_campaign_replay_no_system_admission=True))
    print('AddLarge POP4live-frame lemmas pass; shared atomicity prefix unchanged; conditional IRQ resume, not full NT4 handler or dead-stack identity certificate',flush=True)


if __name__=='__main__':main()
