"""Resume only the unaccepted controlled interleaving; preserve216 earlier cases."""
from v57_common import *
import qualify_MDL_chain_handoff_v57 as bank
from unicorn import UC_HOOK_CODE
from unicorn import x86_const as U

def main():
    plan=read(OUT/'MDL/chain-handoff-predeclared.json');assert sha(ROOT/'qualify_MDL_chain_handoff_v57.py')==plan['source_sha256']
    emit('MDL/chain-handoff-partial-run.json',dict(time_UTC=utcnow(),source_sha256=plan['source_sha256'],
        interrupted_at='qualify_MDL_chain_handoff_v57.py line81, assertion on intended pause PC',
        completed_preceding_assertion_barriers=['216 positive cases and len(rows)==216','null head original fault frontier','fresh descriptor aliases existing node yields self-cycle'],
        source_runtime_trace_reached_line81_after_all_three_barriers=True,
        reason='end-address pause did not stop at intended cached translation boundary; no interleaving result accepted',
        full_completed_results_not_yet_published=True,retained_positive_cases_not_replayed=True,
        recovery='Explicit code hook only for new controlled interleaving; original216-case driver unchanged'))
    u=bank.machine();s=bank.setup(u,1,0,1,1,mdl=0x90000,frame=0x80800);seen=[]
    def pause(machine,pc,size,user):
        if pc==bank.BASE+0x117df:seen.append(pc);machine.emu_stop()
    hook=u.hook_add(UC_HOOK_CODE,pause);u.emu_start(bank.START,bank.STOP,count=1000);u.hook_del(hook)
    assert seen==[bank.BASE+0x117df]and u.reg_read(U.UC_X86_REG_EIP)==seen[0]
    first=u.context_save();a_target=u.reg_read(U.UC_X86_REG_EAX);a_mdl=u.reg_read(U.UC_X86_REG_ECX)
    assert a_target==0x91000 and a_mdl==0x90000 and bank.r32(u,a_target)==0
    bank.setup(u,1,0,1,1,mdl=0x90400,frame=0x82800);u.emu_start(bank.START,bank.STOP,count=1000)
    second_return=u.reg_read(U.UC_X86_REG_EAX);after_second=bank.r32(u,0x91000)
    assert u.reg_read(U.UC_X86_REG_EIP)==bank.STOP
    u.context_restore(first);u.emu_start(bank.BASE+0x117df,bank.STOP,count=1000)
    first_return=u.reg_read(U.UC_X86_REG_EAX);after_first=bank.r32(u,0x91000)
    assert u.reg_read(U.UC_X86_REG_EIP)==bank.STOP and second_return==after_second==0x90400 and first_return==after_first==0x90000
    assert bank.r32(u,0xa0004)==0x91000 and bank.r32(u,0x90000)==bank.r32(u,0x90400)==0
    emit('MDL/chain-handoff-byte-results.json',dict(time_UTC=utcnow(),
        positive216_cases_and_two_invalid_precondition_results_reused_from_preceding_assertion_barriers=True,
        partial_run_receipt_sha256=sha(OUT/'MDL/chain-handoff-partial-run.json'),
        descriptor_whole256bytes_saved_GPR_RET20_IRP_and_old_nodes_checked_by_original_driver=True,
        untouched8headerbytes_and_PFNarea_preserved_by_original_driver=True,
        new_interleaving=dict(paused_PC=hex(seen[0]),first_pending_store_target=hex(a_target),first_pending_mdl=hex(a_mdl),
            second_return=hex(second_return),link_after_second=hex(after_second),first_return=hex(first_return),link_after_first=hex(after_first),
            both_successfully_returned_but_second_unreachable=True),
        caller_exclusive_IRP_chain_ownership_required=True,allocator_thread_safety_not_IRP_chain_serialization=True,
        original_NT4_bytes_not_modified=True,post_allocator_handoff_only_no_allocator_success_stub=True,
        no_actual_capacity_residency_generation_full_lifetime_or_OS_certificate=True,no_system_candidate_or_admission=True,
        no_replay_of_accepted216cases=True,protocol_sha256=sha(OUT/'MDL/chain-handoff-predeclared.json')))
    append_bytes(ROOT/'INTERRUPTIONS.md','## v57 MDL controlled-pause recovery',
        'El banco original de handoff superó216casos/negativo cabezaNULL/negativo frescura antes de fallar su pausa por end-address en una traducción cacheada. Fuente/hash y barreras previas conservados; no se repitieron216casos. Continuación usa hook de PC explícito sólo para nuevo interleaving: dos anexadores retornan, últimoenlace sobrescribe descriptorB. Es obligación de serialización del llamador, no certificado de schedulerNT4 ni nuevaoptimización.')
    print('MDL handoff resumed without216case replay:actual byte interleaving loses second descriptor; caller chain serialization necessary',flush=True)

if __name__=='__main__':main()
