"""Bind the newly observed hidden TR to sealed native NMI structures; no delivery."""
from v57_common import *
from audit_runtime_interlocked_v55 import Resident
from bind_native_NMI_taskgate_v56 import descriptor


def main():
    name='context-domain-profile386-r1';analysis=read(OUT/(name+'-analysis.json'));probe=read(OUT/name/'entry-contexts.json')
    assert analysis['functional_workload_pass']and probe['hits']==201535
    assert all(b['properties']==65535 for b in probe['buckets'])
    classes={tuple(b['segments_and_TR'][21:])for b in probe['buckets']};assert len(classes)==1
    tr=list(next(iter(classes)));assert tr[:3]==[0x28,0x8001d000,0x20ab]and tr[5]==0x8b
    folder=OUT/name/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();val=lambda at:struct.unpack('<I',cap.read(at,4))[0]
    idt=val(0xffdff038);gdt=val(0xffdff03c);current=val(0xffdff040)
    current_desc=descriptor(cap.read(gdt+0x28,8));assert current_desc['base']==current==tr[1]and current_desc['limit']==tr[2]and current_desc['access']==0x8b
    gate=cap.read(idt+16,8);assert struct.unpack_from('<H',gate,2)[0]==0x58 and(gate[5]&15)==5
    incoming_desc=descriptor(cap.read(gdt+0x58,8));assert incoming_desc['access']==0x89
    incoming=cap.read(incoming_desc['base'],104);prior=read(OUT/'NMI-taskgate-incoming-context-and-port-consumers.json')
    assert all(hashlib.sha256(incoming).hexdigest()==r['NMI_TSS_sha256']for r in prior['captures'])
    assert incoming_desc['base']==0x8014b308 and tr[1]+104<=incoming_desc['base']
    examples=[dict(phase=b['phase'],return_PC=b['return_PC'],flags=b['first_example'][3])for b in probe['buckets']]
    emit('NMI-observed-hidden-TR-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        qualification_sha256=sha(OUT/'context-domain-calibration/qualification.json'),
        profile_analysis_sha256=sha(OUT/(name+'-analysis.json')),profile_probe_sha256=sha(OUT/name/'entry-contexts.json'),
        observed_helper_entries=probe['hits'],all_entries_properties65535=True,
        cached_TR_fields=['selector','base','limit','limit_low','limit_high','access','ar_high'],cached_TR=tr,
        captured_TR_is_model_cache_not_inferred_from_GDT=True,
        scope='Observed helper entries in this new reference cohort; no claim of the live register state at another instant',
        closed_RAM_sha256=meta['ram_sha256'],PCR_current_TSS=current,current_GDT_descriptor=current_desc,
        vector2_task_gate=gate.hex(),incoming_TSS_descriptor=incoming_desc,incoming_TSS104bytes=incoming.hex(),
        incoming_TSS_sha256=hashlib.sha256(incoming).hexdigest(),incoming_image_equal_to_three_earlier_closed_captures=True,
        actual_cached_outgoing_TSS_base_matches_static_PCR_GDT_binding=True,
        current_and_incoming_TSS104byte_linear_storage_distinct=True,
        new_observation_closes=['Per-hit DWORD stack alignment in201535observed entries','Per-hit nonwrapping stack/source interval','Per-hit SavedESP=source+32','CachedTR selector/base/limit/access for these entries'],
        not_retroactively_assigned_to_older_profile=True,
        SavedESP_shortcut_generic_negative_remains='Arbitrary supplied context images in existing normal tests need not satisfy the newly observed PUSHAD invariant; no transparent generic helper replacement inferred.',
        first_example_RF1_buckets=sum(bool(x['flags']&0x10000)for x in examples),first_example_total_buckets=len(examples),
        RF_TF_values_are_first_examples_not_per_hit_histograms=True,
        no_new_RF_universal_emulator_or_architectural_certificate=True,
        remaining=['Actual hardware/model taskgate delivery/faults and interrupted-version resumption','HAL port I/O and transitive display callbacks','KeBugCheckEx dump and KD context consumers','Owned stack lifetime and physical separation from task-state/device storage beyond these observations'],
        no_TSS_or_dead_stack_bytes_silently_added_to_R=True,
        no_NMI_injection_no_CPU_OS_or_solver_replay_no_admission=True))
    print('New hiddenTR binding:selector28/base8001D000/limit20AB in201535entries, matching closed PCR/GDT; incomingNMITSS unchanged. No NMI delivery certificate.',flush=True)


if __name__=='__main__':main()
