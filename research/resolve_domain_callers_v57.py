from v57_common import *
from audit_runtime_interlocked_v55 import Resident
from collections import Counter


def main():
    name='context-domain-profile386-r1';path=OUT/(name+'-analysis.json');analysis=read(path)
    original_path=OUT/'context-profile386-r1-caller-resolution.json';original=read(original_path)
    assert {r['return_PC']for r in analysis['unknown_callers']}=={original['unique_return_PC']}
    folder=OUT/name/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes()
    module=next(m for m in meta['loaded_kernel_modules']if m['module'].lower()=='win32k.sys')
    prefix=bytes.fromhex(original['prefix_bytes']);start=original['unique_return_PC']-len(prefix)
    assert cap.read(module['base'],2)==b'MZ'
    nt=struct.unpack('<I',cap.read(module['base']+60,4))[0]
    assert cap.read(module['base']+nt,4)==b'PE\0\0'and cap.read(module['base']+nt+24,2)==b'\x0b\x01'
    size=struct.unpack('<I',cap.read(module['base']+nt+24+56,4))[0]
    assert module['base']<=start<original['unique_return_PC']<module['base']+size
    assert cap.read(start,len(prefix))==prefix
    target=struct.unpack('<I',cap.read(module['base']+original['local_function_pointer_RVA'],4))[0]
    assert target==0x801f2c40
    rows=[];modules=Counter()
    for row in analysis['caller_rows']:
        current=dict(row)
        if current['module']=='UNKNOWN':assert row['return_PC']==original['unique_return_PC'];current['module']='win32k.sys'
        modules[current['module']]+=current['observed_entries'];rows.append(current)
    assert sum(modules.values())==analysis['observed_helper_entries']==201535
    emit(name+'-caller-resolution.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),
        original_new_profile_analysis_sha256=sha(path),old_canonical_prefix_binding_sha256=sha(original_path),
        new_RAM_sha256=meta['ram_sha256'],WIN32K_base=module['base'],WIN32K_SizeOfImage_from_resident_PE32_header=size,prefix_start=start,prefix_bytes=prefix.hex(),prefix_resident_equal_to_bound_original=True,
        local_slot=module['base']+original['local_function_pointer_RVA'],resident_target=target,
        original_unknown_rows_retained=True,new_observed_callers_all_classified=True,
        dynamic_entries_by_module=dict(modules),resolved_caller_rows=rows,
        properties_newly_measured_per_hit_not_inferred_from_prefix_alone=True,
        no_unobserved_indirect_consumer_exclusion_claim=True,no_CPU_query_or_guest_replay=True))
    print('New domain profile caller resolution:',dict(modules),'all current observed callers classified; no unobserved consumer exclusion',flush=True)


if __name__=='__main__':main()
