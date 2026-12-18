"""Derive a new Compare64 whole-routine paged fixture; never edit prior banks."""
from v58_common import *

def replace_once(text,old,new):
    assert text.count(old)==1,(old,text.count(old))
    return text.replace(old,new)

def main():
    source=ROOT/'atomic_EA_PIT_v58.py';s=source.read_text(encoding='utf-8')
    s=s[s.index('from v58_common import *'):]
    s=s.replace("BANK='atomic-EA-PIT'","BANK='Compare64-PIT'")
    s=replace_once(s,"bodies=[(OUT/'atomic-EA-fold'/n).read_bytes()for n in ['original-selected-XADD87.bin','candidate-selected-XADD87.bin']]","bodies=[(OUT/'Compare64-regalloc'/n).read_bytes()for n in ['original.bin','candidate47.bin']]")
    s=replace_once(s,"assert [len(b)for b in bodies]==[87,87]","assert [len(b)for b in bodies]==[50,47]")
    s=replace_once(s,"assert read(OUT/'atomic-EA-fold/normal-compositional-contract.json')['passed']","assert read(OUT/'Compare64-regalloc/normal-alias-equivalence.json')['all_feasible_proved']")
    lo=s.index("    if kind=='qualification':");hi=s.index('    # PDE0 identity;',lo)
    s=s[:lo]+'''    if kind=='qualification':
        for case in range(3):
            for seed in [0,0xffffffff]:
                for variant in range(2):rows.append(dict(id=len(rows),case=case,n=8,pair=0,order=0,group=seed,part=variant,variant=variant,seed=seed))
    else:
        for case in range(1):
            for n in [256,1024]:
                for pair in range(3):
                    for order in range(2):
                        for group in range(8):
                            for part in range(4):
                                variant=(((part^(part>>1))&1)^order)if pair==0 else 0 if pair==1 else 1
                                rows.append(dict(id=len(rows),case=case,n=n,pair=pair,order=order,group=group,part=part,variant=variant,seed=[0,0x12345678,0xffffffff,0x80000000][group%4]))
'''+s[hi:]
    s=replace_once(s,'mov edi,0x801f731d;mov ecx,87;mov al,0x90;rep stosb;\n    mov edi,0x801f731d;mov ecx,87;cmp dword ptr [0x80064],0;je copy_body;mov ecx,87;',
        'mov eax,[0x80044];mov [0x800b0],eax;\n    mov edi,0x8013e3ec;mov ecx,50;mov al,0xcc;rep stosb;\n    mov edi,0x8013e3ec;mov ecx,50;cmp dword ptr [0x80064],0;je copy_body;mov ecx,47;')
    lo=s.index('    mov eax,[0x80084];mov [0x400000],eax;add eax,1;pushfd;');hi=s.index('    mov esp,[0x80060];pop ecx;',lo)
    invoke='''    mov eax,[0x80084];mov [0x400000],eax;mov dword ptr [0x400004],0x87654321;
    mov dword ptr [0x400100],0xa1b2c3d4;mov dword ptr [0x400104],0x11223344;
    mov [0x400200],eax;mov dword ptr [0x400204],0x87654321;
    cmp dword ptr [0x800b0],1;jne check_high;xor dword ptr [0x400200],1;
    check_high:cmp dword ptr [0x800b0],2;jne inputs_done;xor dword ptr [0x400204],1;
    inputs_done:mov esp,0x90000800;mov eax,0x22334455;mov ecx,0x400000;mov edx,0x400100;
    mov ebx,0x44556677;mov ebp,0x55667788;mov esi,0x66778899;mov edi,0x778899aa;
    push 0;push 0x400200;push 2;popfd;call 0x8013e3ec;
    mov [0x80088],edx;mov [0x80090],esp;mov [0x80098],ecx;mov [0x8009c],eax;
    pushfd;pop edx;mov [0x8008c],edx;xor edx,2;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov edx,ebx;xor edx,0x44556677;or [0x8005c],edx;
    mov edx,ebp;xor edx,0x55667788;or [0x8005c],edx;
    mov edx,esi;xor edx,0x66778899;or [0x8005c],edx;
    mov edx,edi;xor edx,0x778899aa;or [0x8005c],edx;
    mov edx,[0x80084];xor edx,eax;or [0x8005c],edx;
    mov edx,[0x80088];xor edx,0x87654321;or [0x8005c],edx;
    mov edx,ecx;xor edx,0x11223344;or [0x8005c],edx;
    mov edx,[0x80084];mov ecx,0x87654321;cmp dword ptr [0x800b0],0;jne expected_target;
    mov edx,0xa1b2c3d4;mov ecx,0x11223344;
    expected_target:xor edx,[0x400000];or [0x8005c],edx;xor ecx,[0x400004];or [0x8005c],ecx;
    mov edx,[0x400100];xor edx,0xa1b2c3d4;or [0x8005c],edx;
    mov edx,[0x400104];xor edx,0x11223344;or [0x8005c],edx;
    mov edx,[0x80084];cmp dword ptr [0x800b0],1;jne expected_low;xor edx,1;
    expected_low:xor edx,[0x400200];or [0x8005c],edx;
    mov edx,0x87654321;cmp dword ptr [0x800b0],2;jne expected_high;xor edx,1;
    expected_high:xor edx,[0x400204];or [0x8005c],edx;
'''
    s=s[:lo]+invoke+s[hi:]
    s=s.replace("case_names=['zero seed','one seed','signed boundary','carry boundary']if kind=='qualification'else['Whole selected active XADD fallback plus unchanged original PrepareWrite helper']","case_names=['success','low mismatch','high mismatch']if kind=='qualification'else['Whole active CompareExchange64 success path']")
    s=s.replace('original_virtual_address=0x801f731d','original_virtual_address=0x8013e3ec')
    s=s.replace("scope='Complete selected87byte XADD fallback at its original virtualPC plus unchanged529byte PrepareWrite, real paging, own target and stack. Harness maps original continuation to RET. Same writable4byte RAM domain only; inclusive common init/checks; not an NT4 API or system performance result.'","scope='Complete CompareExchange64 original50 vs register-allocation47 at original virtualPC, real paging, own ordinary8byte RAM and flat equal valid SS/DS. All3paths qualified; only observed active success path timed. No NT4 API or system speedup claim.'")
    s=s.replace('bootstrap_seed=5818','bootstrap_seed=5864')
    s=s.replace('native_XADD_defined_ADD_FLAGS_and_preserved_nonarithmetic_FLAGS_expected=True','native_complete_entry_FLAGS_restoration_expected=True')
    s=s.replace('candidate_kind="18byte effective-address preparation,5instructions to3; helper/CALLPC/CPU selected suffix unchanged"','candidate_kind="Target EBX/replacementLo EBP; remove3disp0bytes; same instruction count and ordered data accesses"')
    s=s.replace('Atomic-EA','Compare64').replace("where='atomic-EA-PIT/", "where='Compare64-PIT/")
    path=ROOT/'Compare64_PIT_v58.py';put(path,('"""New complete Compare64 fixture; equal flat SS/DS domain explicit."""\n'+s).encode())
    a=(ROOT/'analyze_atomic_EA_PIT_v58.py').read_text(encoding='utf-8').replace("where='atomic-EA-PIT/'+kind","where='Compare64-PIT/'+kind")
    a=replace_once(a,"        from analyze_ENTER_TF_NT4_v58 import addflags\n",'')
    a=replace_once(a,"assert row[6]==0x400000 and row[7]==(spec['seed']+1)&0xffffffff","assert row[6]==0x11223344 and row[7]==(0xa1b2c3d4 if spec['case']==0 else spec['seed'])")
    a=replace_once(a,"assert row[10]==0x33445566 and row[11]&~0x60==0x600007","assert row[10]==0x87654321 and row[11]&~0x60==0x600007")
    a=replace_once(a,"assert row[12]==2|addflags(spec['seed'],1) and row[13]==0x90000800 and row[14]==spec['seed']","assert row[12]==2 and row[13]==0x90000800 and row[14]==spec['seed']")
    a=a.replace('original_XADD_defined_FLAGS_and8GPR_and_stack_checked_each_call','all8GPR_full_entry_FLAGS_and_stack_checked_each_call').replace('assert len(values)==8','assert len(values)==12').replace('Atomic-EA paged fixture qualification passed:','Compare64 paged fixture qualification passed:').replace('2variants x4arithmetic seeds;8GPR/XADD-FLAGS/stack/target/PIT/CPU checked','2variants x3paths x2seeds;8GPR/fullFLAGS/stack/target/exchange/comparand/PIT/CPU checked')
    put(ROOT/'analyze_Compare64_PIT_v58.py',a.encode())
    emit('Compare64-PIT/derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),template_sha256=sha(source),derived_builder_sha256=sha(path),derived_analyzer_sha256=sha(ROOT/'analyze_Compare64_PIT_v58.py'),
        old_files_unmodified=True,new_paths_and_arithmetic_oracles=True,helper_present_as_unused_fixture_data_only=True,all_three_data_objects_checked_each_call=True,prior_accepted_cohorts_not_replayed=True,no_admission=True))
    print('Compare64 independent builder and analyzer derived; not yet executed')

if __name__=='__main__':main()
