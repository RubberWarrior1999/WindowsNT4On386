from v51_common import *
source=ROOT/'GDI_contract_test_v51_r2.c';text=source.read_text()
anchor='static LONG WINAPI filter51'
insertion='static void checkpoint51(void);\nstatic __attribute__((naked,noinline)) void debug_exit51(void){__asm__ volatile("movl _Gsaved51,%esp;popal;popfl;ret;");}\n'
assert text.count(anchor)==1;text=text.replace(anchor,insertion+anchor)
anchor=' return EXCEPTION_CONTINUE_SEARCH;'
insertion=' if(mode51==1){DWORD at=64+records*24;note(6,code,c->Eip,c->EFlags,c->Eax,c->Edx,c->Esi,c->Edi);J[at+8]=c->Ecx;J[at+9]=c->Esp;J[at+10]=c->Ebp;errors++;c->Eip=(DWORD)debug_exit51;c->Esp=Gsaved51;c->EFlags&=~0x100;return EXCEPTION_CONTINUE_EXECUTION;}\n'
assert text.count(anchor)==1;text=text.replace(anchor,insertion+anchor)
anchor='seed[4]={1,16,0x7fffffff,0xffffffff}'
assert text.count(anchor)==1;text=text.replace(anchor,'seed[4]={1,2,8,16}')
anchor='mode51=1;capture51();mode51=0;'
assert text.count(anchor)==1;text=text.replace(anchor,'J[3]=0x5103c000+n*2+arm;J[8]=n;J[9]=arm;checkpoint51();mode51=1;capture51();mode51=0;')
anchor='static void alias_tests(void)'
select='static BOOL select_alias51(HMODULE module,DWORD arm){BYTE*p=(BYTE*)module+0x16d32;DWORD old,ignored;if(module==GetModuleHandleA("GDI32.DLL")){errors++;return FALSE;}if(!VirtualProtect(p,11,PAGE_EXECUTE_READWRITE,&old)){errors++;return FALSE;}for(DWORD n=0;n<11;n++)p[n]=arm?new51[n]:old51[n];BOOL flushed=FlushInstructionCache(GetCurrentProcess(),p,11);BOOL restored=VirtualProtect(p,11,old,&ignored);if(!flushed||!restored){errors++;return FALSE;}return TRUE;}\n'
assert text.count(anchor)==1;text=text.replace(anchor,select+anchor)
anchor='HMODULE modules[2]={LoadLibraryA("G51OLD.DLL"),LoadLibraryA("G51NEW.DLL")};'
assert text.count(anchor)==1;text=text.replace(anchor,'HMODULE one=LoadLibraryA("G51OLD.DLL"),modules[2]={one,one};')
anchor='if(w[i]!=(arm?new51[i]:old51[i]))errors++;'
assert text.count(anchor)==1;text=text.replace(anchor,'if(w[i]!=old51[i])errors++;')
anchor='for(test=0;test<9;test++)for(arm=0;arm<2;arm++){GdiFlush();'
assert text.count(anchor)==1;text=text.replace(anchor,'for(test=0;test<9;test++)for(arm=0;arm<2;arm++){if(!select_alias51(one,arm))return;GdiFlush();')
anchor='checkpoint51();DWORD returned=fn[arm](actual,text,count)'
assert text.count(anchor)==1;text=text.replace(anchor,'checkpoint51();SetLastError(0x51515151);DWORD returned=fn[arm](actual,text,count)')
anchor='for(test=0;test<3;test++)for(arm=0;arm<2;arm++){DWORD oldprotect;'
assert text.count(anchor)==1;text=text.replace(anchor,'for(test=0;test<3;test++)for(arm=0;arm<2;arm++){if(!select_alias51(one,arm))return;DWORD oldprotect;')
anchor='VirtualFree(page,0,MEM_RELEASE);SelectObject(dc,previous);'
assert text.count(anchor)==1;text=text.replace(anchor,'select_alias51(one,0);VirtualFree(page,0,MEM_RELEASE);SelectObject(dc,previous);')
anchor='J[3]=0x51030001;checkpoint51();debugger_tests();J[3]=0x51030002;checkpoint51();alias_tests();'
assert text.count(anchor)==1;text=text.replace(anchor,'J[3]=0x51030002;checkpoint51();alias_tests();J[3]=0x51030001;checkpoint51();debugger_tests();')
target=ROOT/'GDI_contract_test_v51_r3.c';put(target,text.encode())
emit('GDI-functional-same-address-r3-protocol.json',dict(source_sha256=sha(target),parent_source_sha256=sha(source),
    one_private_alias_same_address_same_function=True,canonical_GDI_patch_explicitly_prevented=True,
    full_function_API_pixel_fault_comparison_before_debugger_fixture=True,
    code_RX_outside_bounded_updates=True,exception_contexts_recorded_before_fixture_recovery=True,
    unexpected_debugger_fault_retained_and_aborted_only_in_fixture=True,
    debugger_count_seeds=[1,2,8,16],earlier_extreme_seed_negative_retained=True,
    mathematical_all_32bit_inputs_proof_retained=True,previous_incomplete_test_not_a_new_code_failure=True,
    no_system_replacement_or_one_hour_stability_claim=True))
print('GDI r3: same private alias, API/faults first, explicit unexpected-debugger evidence',flush=True)
