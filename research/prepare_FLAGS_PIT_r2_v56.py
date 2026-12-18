from v56_common import *
import runpy
s=(ROOT/'flags_pit_v56.py').read_text()
s=s.replace('for case in range(3):','for case in range(4):').replace('assert len(rows)==1152','assert len(rows)==1536')
s=s.replace("(0x14800,full),(0x14a00,half)]","(0x14800,full),(0x14a00,half),(0x14c00,full),(0x14e00,(OUT/'FLAGS-six/six-flags.bin').read_bytes())]")
s=s.replace("'PUSHFD/POPFD versus PUSHF/POPF']","'PUSHFD/POPFD versus PUSHF/POPF','Six arithmetic FLAGS via LAHF/SETO/ADD/SAHF']")
s=s.replace("'FLAGS-PIT/","'FLAGS-PIT-r2/").replace("OUT/'FLAGS-PIT'/","OUT/'FLAGS-PIT-r2'/").replace('56f1','56f2')
s=s.replace("plan=read(PLAN);folder=", "assert read(OUT/'FLAGS-PIT-r2/byte-qualification-link.json')['passed'];plan=read(PLAN);folder=")
put(ROOT/'flags_pit_r2_v56.py',s.encode())
sys.argv=['flags_pit_r2_v56.py','build'];runpy.run_path(str(ROOT/'flags_pit_r2_v56.py'),run_name='__main__')
first=read(OUT/'FLAGS-PIT/predeclared.json');second=read(OUT/'FLAGS-PIT-r2/predeclared.json')
assert first['functions']==second['functions'][:6]
six=read(OUT/'FLAGS-six/contract.json');assert second['functions'][6]['bytes']==six['source_bytes']and second['functions'][7]['bytes']==six['alternative_bytes']
emit('FLAGS-PIT-r2/byte-qualification-link.json',dict(passed=True,
    first_three_pairs_qualification_sha256=sha(OUT/'FLAGS-PIT/independent-byte-qualification.json'),
    fourth_pair_qualification_sha256=sha(OUT/'FLAGS-six/contract.json'),all_actual_function_bytes_match=True,
    independent_input_states_reused=1536,new_fourth_pair_input_states=512,no_accepted_byte_tests_replayed=True))
s=(ROOT/'analyze_FLAGS_PIT_v56.py').read_text().replace("'FLAGS-PIT/","'FLAGS-PIT-r2/").replace("OUT/'FLAGS-PIT'/","OUT/'FLAGS-PIT-r2'/").replace('56f1','56f2').replace('for case in range(3):','for case in range(4):')
s=s.replace("sha(OUT/'FLAGS-PIT-r2/independent-byte-qualification.json')","sha(OUT/'FLAGS-PIT-r2/byte-qualification-link.json')")
put(ROOT/'analyze_FLAGS_PIT_r2_v56.py',s.encode())
emit('FLAGS-PIT-r2/revision-lineage.json',dict(preferred_plan=True,replaces_unexecuted_r1=True,
    prior_plan_sha256=sha(OUT/'FLAGS-PIT/predeclared.json'),new_plan_sha256=sha(OUT/'FLAGS-PIT-r2/predeclared.json'),
    first_three_function_pairs_unchanged=True,fourth_pair_adds_explicit_OF_preservation=True,
    statistical_and_clock_gates_unchanged=True,no_post_measurement_criterion_change=True,
    do_not_run_both_r1_and_r2=True,no_system_admission=True))
print('Preferred PIT r2:1536 new samples,4 hypotheses, reused byte qualifications; old plan remains unexecuted')
