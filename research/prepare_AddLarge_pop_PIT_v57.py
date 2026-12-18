"""Derive a fresh whole-function fixture, with every changed fragment asserted."""
from v57_common import *


def main():
    assert read(OUT/'AddLarge-pop/byte-results.json')['passed']
    source=(ROOT/'full_service_PIT_v57.py').read_text()
    def change(old,new,count=1):
        nonlocal source
        assert source.count(old)==count,(old,source.count(old),count);source=source.replace(old,new)
    change("BANK='full-service-PIT'","BANK='AddLarge-pop-PIT'")
    start=source.index("    manifest=read(");end=source.index('    rows=[]',start)
    source=source[:start]+"    bodies=[(OUT/'AddLarge-pop'/n).read_bytes()for n in ['original.bin','candidate.bin']]\n    assert len(bodies[0])==49 and len(bodies[1])==43\n    assert read(OUT/'AddLarge-pop/byte-results.json')['passed']\n"+source[end:]
    change('for case in range(2):\n            for variant','for case in range(4):\n            for variant')
    change('seed=0x12345678))','seed=[0,1,0x7fffffff,0xffffffff][case]))')
    change('for case in range(2):\n            for n in [512,2048]:','for case in range(1):\n            for n in [1024,4096]:')
    change('0x801fa080','0x8013e428',4)
    change('mov ecx,346','mov ecx,49',2);change('mov ecx,340','mov ecx,43')
    change('mov eax,[esi+8];mov [0x80064],eax;','mov eax,[esi+12];mov [0x80084],eax;mov eax,[esi+8];mov [0x80064],eax;')
    change('mov ecx,[esi+12];mov dword ptr [0x8005c],0;mov edi,8;','mov ecx,[esi+12];mov dword ptr [0x8005c],0;mov edi,8;') if False else None
    change('warm_loop:call invoke;dec edi;jnz warm_loop;','warm_loop:call invoke;dec edi;jnz warm_loop;mov eax,[0x8005c];mov [0x80094],eax;')
    change('mov eax,[0xa0000870];mov [edi+40],eax;mov eax,[0xc0001000];mov [edi+44],eax;',
        'mov eax,[0x80088];mov [edi+40],eax;mov eax,[0x400004];mov [edi+44],eax;mov eax,[0x8008c];mov [edi+48],eax;mov eax,[0x80090];mov [edi+52],eax;mov eax,[0xc0001000];mov [edi+56],eax;mov eax,[0x80094];mov [edi+60],eax;')
    start=source.index('    invoke:push ebx;');end=source.index('    clock:xor eax',start)
    invoke='''    invoke:push ebx;push ebp;push esi;push edi;mov [0x80060],esp;
    mov eax,[0x80084];mov [0x400000],eax;mov dword ptr [0x400004],0x87654321;
    mov esp,0x90000800;push 0x11223344;push 0;push 1;push 0x400000;
    mov ebx,0x44556677;mov ebp,0x55667788;mov esi,0x66778899;mov edi,0x778899aa;
    push 2;popfd;call 0x8013e428;
    mov [0x80088],edx;mov [0x80090],esp;pushfd;pop edx;mov [0x8008c],edx;xor edx,0x82;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov edx,ebx;xor edx,0x44556677;or [0x8005c],edx;
    mov edx,ebp;xor edx,0x55667788;or [0x8005c],edx;
    mov edx,esi;xor edx,0x66778899;or [0x8005c],edx;
    mov edx,edi;xor edx,0x778899aa;or [0x8005c],edx;
    mov edx,[0x80084];xor edx,eax;or [0x8005c],edx;
    mov edx,[0x80088];xor edx,0x87654321;or [0x8005c],edx;
    mov edx,[0x80084];add edx,1;xor edx,ecx;or [0x8005c],edx;
    mov edx,[0x400000];xor edx,ecx;or [0x8005c],edx;
    mov edx,0x87654321;cmp dword ptr [0x80084],0xffffffff;jne high_ready;inc edx;
    high_ready:xor edx,[0x400004];or [0x8005c],edx;
    mov esp,[0x80060];pop edi;pop esi;pop ebp;pop ebx;ret;
'''
    source=source[:start]+invoke+source[end:]
    change("case_names=['full warm private service CAS match','full warm private service CAS mismatch']","case_names=['zero seed','one seed','signed boundary','carry boundary']if kind=='qualification'else['whole original AddLargeInteger versus new POP epilogue']")
    change('original_virtual_address=0x801fa080','original_virtual_address=0x8013e428') if 'original_virtual_address=0x801fa080' in source else None
    change('lengths=[512,2048]','lengths=[1024,4096]')
    change('bootstrap_seed=5701','bootstrap_seed=5743')
    change("scope='Complete actual staged warm service with real paging, CPL0 synthetic PCR/thread/trap; inclusive common caller reset/checksum/flags and stack checks. No syscall transition or whole Win32 API or Windows global speedup.'", "scope='Complete49/43byte AddLargeInteger at original virtualPC with real paging, own target and stack. Inclusive common caller initializes and checks64bit target,8GPR,flags and stack every call. Unused PCR/thread/trap setup inherited only as paging fixture; function does not consume them. No Windows API or OS speedup.'")
    change('no_native_cold_success_stub=True,unexpected_escape_rejects_fixture=True,','no_native_cold_success_stub=True,unexpected_escape_rejects_fixture=True,\n        original_SUB_before_PUSHFD_FLAGS0x82_expected=True,warm_error_word_preserved=True,\n        candidate_kind="Epilogue only; second argument-pointer reload retained",')
    change('previous_component_result_not_reused_as_full_service_result=True','previous_component_result_not_reused_as_full_service_result=True') if False else None
    change("'full-service-","'AddLarge-pop-",2)
    change('Whole-service','AddLarge-pop',2)
    put(ROOT/'AddLarge_pop_PIT_v57.py',source.encode())
    analyzer=(ROOT/'analyze_full_service_PIT_v57.py').read_text().replace("where='full-service-PIT/'","where='AddLarge-pop-PIT/'")
    old="assert row[4]==(spec['seed']*spec['n'])&0xffffffff and row[5]==0 and row[6]==spec['seed']\n        assert row[7]==(0xa1b2c3d4 if spec['case']==0 else spec['seed'])and row[10]==0x202 and row[11]&~0x60==0x600007"
    new="assert row[4]==(spec['seed']*spec['n'])&0xffffffff and row[5]==row[15]==0 and row[6]==(spec['seed']+1)&0xffffffff\n        assert row[7]==(spec['seed']+1)&0xffffffff and row[10]==0x87654321 and row[11]==0x87654321+int(spec['seed']==0xffffffff)\n        assert row[12]==0x82 and row[13]==0x90000800 and row[14]&~0x60==0x600007"
    assert old in analyzer;analyzer=analyzer.replace(old,new).replace('assert len(values)==4','assert len(values)==8').replace('for case in range(2):','for case in range(1):')
    analyzer=analyzer.replace('real_paging_PCR_FS_recursive_tables_target_and_saved_user_CF_checked=True','real_paging_target_and_64bit_carry_checked=True').replace('full_service_kernel_FLAGS_and_stack_restore_checked_each_call=True','original_SUB_derived_FLAGS_and8GPR_and_stack_checked_each_call=True')
    analyzer=analyzer.replace('2variants x2CAS outcomes;flags/stack/CF/PIT/CPU checked','2variants x4arithmetic seeds;8GPR/SUB-FLAGS/stack/target/PIT/CPU checked').replace('full warm private service','AddLargeInteger').replace('Full-service','AddLarge-pop')
    put(ROOT/'analyze_AddLarge_pop_PIT_v57.py',analyzer.encode())
    emit('AddLarge-pop-PIT/derivation.json',dict(time_UTC=utcnow(),parent_fixture_sha256=sha(ROOT/'full_service_PIT_v57.py'),parent_analyzer_sha256=sha(ROOT/'analyze_full_service_PIT_v57.py'),new_fixture_sha256=sha(ROOT/'AddLarge_pop_PIT_v57.py'),new_analyzer_sha256=sha(ROOT/'analyze_AddLarge_pop_PIT_v57.py'),
        measurement_samples384=True,qualification_rows8=True,normal_math_and128new_paired_cases_passed=True,no_native_test_launched=True,
        prior_AddLarge_reload_elimination_not_retested=True,original_data_accesses_retained=True,qualify_then_measure_under_existing_gates=True))
    print('AddLarge new epilogue paged whole-function PIT source/analyzer prepared;8qualification rows then384samples; no coordinator launched',flush=True)


if __name__=='__main__':main()
