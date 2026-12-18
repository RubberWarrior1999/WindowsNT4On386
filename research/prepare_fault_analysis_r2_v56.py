from v56_common import *
p=ROOT/'analyze_native_fault_v56.py';s=p.read_text()
s=s.replace('def oracle(c):','def oracle(c,previous_words=None):')
s=s.replace("u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,0x400000)","u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0,0x400000)\n    if previous_words is not None:u.mem_write(0x200000,struct.pack('<2I',*previous_words))")
s=s.replace("u.reg_write(UC_X86_REG_EFLAGS,0x202);u.emu_start", "u.reg_write(UC_X86_REG_EFLAGS,0x202);initial_words=list(struct.unpack('<2I',bytes(u.mem_read(0x200000,8))));u.emu_start")
s=s.replace('return dict(GPR=', 'return dict(initial_page_words=initial_words,GPR=')
s=s.replace('rows=[];problems=[]','rows=[];problems=[];previous_words=None')
s=s.replace('expected=oracle(c);complete=',"expected=oracle(c,previous_words);previous_words=expected['physical_page_words'];complete=")
s=s.replace("checks['fault_IF']=", "checks['initial_missing_page']=raw[13:15]==expected['initial_page_words']\n        checks['fault_IF']=")
s=s.replace("name+'-fault-analysis.json'","name+'-fault-analysis-r2.json'")
put(ROOT/'analyze_native_fault_r2_v56.py',s.encode())
emit('native-fault-oracle-model-revision.json',dict(first_analysis_sha256=sha(OUT/'native-fault-frontiers386-r1-fault-analysis.json'),
    first_analyzer_sha256=sha(p),new_analyzer_sha256=sha(ROOT/'analyze_native_fault_r2_v56.py'),
    correction='ROM cases share one physical RAM page. The first oracle reset its unused upper DWORD to zero independently for every case. Revised oracle propagates previous expected page words, then applies the original per-case initializers.',
    expected_state_derived_sequentially_not_seeded_from_measured_output=True,
    new_prefault_page_image_comparison_added=True,all_eight_bytes_still_compared=True,
    first_four_discrepancies_retained=True,no_CPU_experiment_replayed=True,RMW_fault_access_class_still_observed_without_physical_hardware_claim=True))
