"""Repair the diagnostic WaitAll interpretation; do not repeat completed OS phases."""
from v55_common import *
from build_guest_v55 import build

def main():
    source=(ROOT/'system_routes_v55.c').read_text();assert sha(ROOT/'system_routes_v55.c')==read(OUT/'system-route-predeclared.json')['source_sha256']
    source=source.replace('LARGE_INTEGER a,b;QueryPerformanceCounter(&a);LONG result=',
        'LARGE_INTEGER a,b;BOOL begin=QueryPerformanceCounter(&a);LONG result=')
    source=source.replace('QueryPerformanceCounter(&b);DWORD*r=H55',
        'BOOL end=QueryPerformanceCounter(&b);DWORD*r=H55')
    source=source.replace('r[13]=(DWORD)counter55;Sleep(0);','r[13]=(DWORD)counter55;r[14]=begin;r[15]=end;Sleep(0);')
    source=source.replace('if(wait!=WAIT_OBJECT_0)return FALSE;for(DWORD t=0;t<4;t++){CloseHandle(threads[t]);',
        'if(wait<WAIT_OBJECT_0||wait>=WAIT_OBJECT_0+4)return FALSE;for(DWORD t=0;t<4;t++){DWORD single=WaitForSingleObject(threads[t],0),exitcode=0;BOOL query=GetExitCodeThread(threads[t],&exitcode);r=note55(32);r[2]=round55;r[3]=t;r[4]=single;r[5]=query;r[6]=exitcode;if(single!=WAIT_OBJECT_0||!query||exitcode!=0)return FALSE;CloseHandle(threads[t]);')
    start=source.index(' phase_begin55(1);');end=source.index(' counter55=(volatile LONG*)VirtualAlloc',start)
    source=source[:start]+' /* Phases1-6 already completed and retained in r1; not repeated. */\n'+source[end:]
    source=source.replace('V55SYS.BIN','V55SY2.BIN')
    assert 'wait>=WAIT_OBJECT_0+4'in source and 'GetExitCodeThread'in source and 'phase_begin55(1)'not in source
    path=ROOT/'system_routes_r2_v55.c';put(path,source.encode());record=build(path,OUT/'system-route-lab-r2')
    emit('system-route-build-r2.json',record)
    protocol=read(OUT/'system-route-predeclared.json')
    protocol.update(source_sha256=sha(path),revision=2,expected_records=365,
        phases={k:v for k,v in protocol['phases'].items()if k in['7','8','99']},
        completed_phases_1_to_6_reused_from='system-route-profile386-r1',
        correction='WaitAll succeeds throughout [WAIT_OBJECT_0,WAIT_OBJECT_0+nCount-1], not only zero. Add per-thread signaled-state/exit-code checks before reading each completed history; persist QPC success booleans.',
        same_AA_acceptance_gate=True,same_Interlocked_operations_and_history_oracle=True,
        original_incomplete_run_preserved=True,
        official_reference='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects')
    emit('system-route-predeclared-r2.json',protocol)
    emit('system-route-harness-correction-r2.json',dict(original_source_sha256=sha(ROOT/'system_routes_v55.c'),
        corrected_source_sha256=sha(path),original_journal_sha256=sha(OUT/'system-route-profile386-r1/V55SYS.BIN'),
        observed_WaitAll_return=3,original_test_incorrectly_required_zero=True,
        new_completed_thread_validation=['WaitAll success range','Each thread handle signaled','Each thread exitcode0','Each QPC begin/end success'],
        no_system_function_or_reference_changed=True,no_accepted_OS_phase_repeated=True,
        no_failed_or_unknown_observation_erased=True))
    print('Repaired diagnostic r2 built: only pending histories/A-A, 365 rows, independent thread joins and QPC booleans',flush=True)

if __name__=='__main__':main()
