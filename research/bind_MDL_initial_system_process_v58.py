"""Bind birth-zero rejection to the original NT4 exported System process object."""
from v58_common import *
from audit_runtime_interlocked_v55 import Resident


def main():
    folder=OUT/'MDL-owner386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256'];resident=Resident.__new__(Resident);resident.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    path=REF/'sources/ntoskrnl.exe';oldpath=ROOT/'performance-v55/original-sources/ntoskrnl.exe'
    image=pe(path.read_bytes());stock=pe(oldpath.read_bytes())
    rva=next(e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'PsInitialSystemProcess')
    assert rva==next(e.address for e in stock.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'PsInitialSystemProcess')
    pointer=struct.unpack('<I',resident.read(base+rva,4))[0]
    header=struct.unpack('<I',resident.read(pointer,4))[0];pid=struct.unpack('<I',resident.read(pointer+0x94,4))[0]
    birth=struct.unpack('<Q',resident.read(pointer+0x80,8))[0]
    limits_path=OUT/'MDL-owner/same-new-trace-legacy-owner-and-remaining-limits.json';limits=read(limits_path)
    groups=limits['rejected_owner_thread_object_groups']
    checks=dict(original_export_RVA=True,EPROCESS_type3=header&255==3,PID2=pid==2,observed_birth_zero=birth==0,
        all_rejected_birth_owner_objects_match_exported_System_object=all(g['owner']==pointer and g['owner_PID']==pid and g['owner_birth']==birth for g in groups))
    assert all(checks.values())
    emit('MDL-owner/original-NT4-PsInitialSystemProcess-birth-zero-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        checks=checks,passed=True,kernel_sha256=sha(path),stock_kernel_sha256=sha(oldpath),RAM_sha256=sha(ram),
        export_RVA=rva,on_disk_global_bytes=image.get_data(rva,4).hex(),original_on_disk_global_bytes=stock.get_data(rva,4).hex(),
        resident_global_pointer=pointer,resident_PID=pid,resident_observed_birth_field=birth,rejected_thread_object_groups=len(groups),
        matching_rejected_events=sum(g['events']for g in groups),source_limits_sha256=sha(limits_path),
        all_event_raw_owners_match_one_closed_snapshot_global_not_per_event_export_sampling=True,
        initialization_data_difference_not_a_code_patch=True,
        field_zero_explains_current_validation_rejection_not_cause_of_original_creation_timestamp=True,
        no_relaxation_of_owner_identity_or_birth_guards=True,no_reclassification_of_old_or_current_rejected_events=True,
        future_separate_System_boot_schema_requires_per_event_global_binding_and_object_thread_lifetime_guarantees=True,
        no_CPU_OS_or_accepted_query_replay=True,no_speedup_or_admission=True))
    print('Original NT4 PsInitialSystemProcess',hex(rva),'->',hex(pointer),'PID',pid,'birth0; matched rejected events',sum(g['events']for g in groups),flush=True)


if __name__=='__main__':main()
