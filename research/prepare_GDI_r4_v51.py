"""Separate valid API cases from fault cases; force a branch after arming TF."""
from v51_common import *
source=ROOT/'GDI_contract_test_v51_r3.c';text=source.read_text()
changes=[
 ('DWORD n,arm,i,baseline[9],ends[2][5]={{2,5,7,9,11},{3,5,9,11,0}}','DWORD n,arm,i,baseline[9],ends[2][6]={{0,2,5,7,9,11},{0,3,5,9,11,0}}'),
 ('BYTE prefix[9]={0x9c,0x81,0x0c,0x24,0,1,0,0,0x9d};for(i=0;i<9;i++)code[i]=prefix[i];for(i=0;i<11;i++)code[9+i]=arm?new51[i]:old51[i];code[20]=0xc3;FlushInstructionCache(GetCurrentProcess(),code,21);',
  'BYTE prefix[11]={0x9c,0x81,0x0c,0x24,0,1,0,0,0x9d,0xeb,0};for(i=0;i<11;i++)code[i]=prefix[i];for(i=0;i<11;i++)code[11+i]=arm?new51[i]:old51[i];code[22]=0xc3;FlushInstructionCache(GetCurrentProcess(),code,23);'),
 ('step_limit51=arm?4:5;','step_limit51=arm?5:6;'),
 ('(DWORD)code+9+ends[arm][i]','(DWORD)code+11+ends[arm][i]'),
 ('c->Eip==codebase51+20','c->Eip==codebase51+22'),
 ('for(test=0;test<9;test++)','for(test=0;test<8;test++)'),
 ('for(test=0;test<3;test++)','for(test=0;test<4;test++)'),
 ('mode51=test==0?2:test==1?3:0;','mode51=(test==0||test==3)?2:test==1?3:0;'),
 ('Pdc51=(DWORD)dc;','Pdc51=test==3?0:(DWORD)dc;'),
 ('if(test<2&&faults51!=1)','if((test<2||test==3)&&faults51!=1)'),
]
for old,new in changes:
    assert text.count(old)==1,(old,text.count(old));text=text.replace(old,new)
target=ROOT/'GDI_contract_test_v51_r4.c';put(target,text.encode())
emit('GDI-r4-debugger-fault-protocol.json',dict(source_sha256=sha(target),parent_source_sha256=sha(source),
    normal_API_cases=8,fault_cases=['noaccess-abort','guard-retry','readonly','invalid-HDC-abort'],
    invalid_HDC_is_caught_before_fixture_abort_in_both_arms=True,
    branch_after_POPFD='EB00 reaches the window start; first expected trap is at that start, then each instruction end',
    original_and_new_expected_traps=[6,5],additional_branch_is_in_fixture_prefix_not_candidate=True,
    prior_deferred_TF_negative_not_erased=True,normal_count_seeds=[1,2,8,16],
    no_kernel_debug_or_general_SEH_changes=True,same_private_alias_same_address=True,
    original_test_invalid_HDC_failure_is_not_a_replacement_regression=True))
print('GDI r4 prepared: eight normal pairs, four controlled fault pairs, explicit TF entry branch',flush=True)
