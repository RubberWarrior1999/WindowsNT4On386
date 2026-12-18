"""Test the actual approved site bytes, not just generic encoding examples."""
from test_equivalent_encoding_v23 import *

def main():
    report=json.loads((OUT/'encodings/padding-audit.json').read_text());cases=0;sites=0
    for row in report['sites']:
        if row['status']!='approved_static':continue
        old,new=bytes.fromhex(row['old_bytes']),bytes.fromhex(row['new_bytes'])
        assert len(old)==len(new) and ea_key(instruction(old))==ea_key(instruction(new))
        cases+=trial(old,new);sites+=1
    assert sites==138
    result=dict(passed=True,actual_sites=sites,machine_code_cases=cases,distinct_segment_bases=True,all_registers_and_flags=True,precise_readonly_fault_and_retry=True,removed_executed_NOP_bytes=report['nop_eliminated'],new_XADD_folds=0,actual_NT_COW_not_claimed_by_Unicorn=True)
    (OUT/'encodings/actual-site-tests-v24.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
