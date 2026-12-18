from v56_common import *

def main():
    s=(ROOT/'verify_closure_integrity_v55.py').read_text().replace('from v55_common import *','from v56_common import *')
    s=s.replace("read(OUT/'system-route-two-cohort-module-integrity.json')","read(ROOT/'performance-v55/system-route-two-cohort-module-integrity.json')")
    s=s.replace("read(OUT/'shared-methods-capsule-receipt.json')","read(ROOT/'performance-v55/shared-methods-capsule-receipt.json')")
    s=s.replace("latest_working_disk_checkpoint='selected-route-steady386-r2-compact-checkpoint.json'", "latest_working_disk_checkpoint=str(max([ROOT/'performance-v55/selected-route-steady386-r2-compact-checkpoint.json']+list(OUT.glob('*compact-checkpoint.json')),key=lambda p:p.stat().st_mtime_ns).relative_to(ROOT))")
    s=s.replace('original_functional_tests_not_replayed=True,','accepted_CPU_PIT_OS_tests_not_replayed=True,formal_replay_exception_recorded=True,')
    s=s.replace("if value.get('path','').endswith('.smt2')", "if isinstance(value.get('path'),str)and value['path'].endswith('.smt2')")
    s=s.replace("if value.get('query_path','').endswith('.smt2')", "if isinstance(value.get('query_path'),str)and value['query_path'].endswith('.smt2')")
    put(ROOT/'verify_integrity_v56.py',s.encode())
    print('Versioned v56 integrity verifier prepared; old verifier unchanged',flush=True)

if __name__=='__main__':main()
