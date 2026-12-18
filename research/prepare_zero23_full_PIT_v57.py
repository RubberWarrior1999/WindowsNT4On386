from v57_common import *

def main():
    assert read(OUT/'context-zero23/scalar-byte-summary.json')['paired_inputs']==320
    s=(ROOT/'zero20_full_PIT_v57.py').read_text().replace('context-zero20','context-zero23').replace('540','529')
    put(ROOT/'zero23_full_PIT_v57.py',s.encode())
    s=(ROOT/'analyze_zero20_full_PIT_v57.py').read_text().replace('context-zero20','context-zero23')
    put(ROOT/'analyze_zero23_full_PIT_v57.py',s.encode())
    s=(ROOT/'run_zero20_full_PIT_v57.py').read_text().replace('context-zero20','context-zero23').replace('zero20-PIT-resource-wait','zero23-PIT-resource-wait').replace('zero20_full_PIT','zero23_full_PIT').replace('analyze_zero20_full_PIT','analyze_zero23_full_PIT').replace('native-followups-resource-wait.json','zero20-DB-resource-wait.json')
    put(ROOT/'run_zero23_full_PIT_v57.py',s.encode())
    emit('context-zero23/PIT-derivation.json',dict(time_UTC=utcnow(),new_builder_sha256=sha(ROOT/'zero23_full_PIT_v57.py'),
        new_analyzer_sha256=sha(ROOT/'analyze_zero23_full_PIT_v57.py'),new_coordinator_sha256=sha(ROOT/'run_zero23_full_PIT_v57.py'),
        parent_zero20_builder_sha256=sha(ROOT/'zero20_full_PIT_v57.py'),
        new_hypothesis='Same-size24byte initialization rewrite,9removed stores, ESP-based initial LEA and EDI-based reset, entire common suffix unchanged; quantify performance vs original complete helper',
        new_candidate_hash=read(OUT/'context-zero23/predeclared.json')['candidate_sha256'],
        byte_bank_print_labels_inherited_Zero20_but_scientific_paths_hashes_and9store_assertions_are_zero23=True,
        accepted_zero20_384sample_campaign_not_replayed=True,
        qualification2rows_before384new_measurement_samples=True,same_statistical_and_wrap_gates=True,
        no_admission_or_PE_patch=True))
    print('New same-size zero23 full-helper PIT lineage prepared; original zero20 bank immutable; no coordinator started',flush=True)

if __name__=='__main__':main()
