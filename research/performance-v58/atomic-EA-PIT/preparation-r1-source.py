"""New full selected XADD+unchanged helper PIT bank, not a prior replay."""
from v58_common import *


def main():
    assert read(OUT/'atomic-EA-fold/normal-compositional-contract.json')['passed']
    source=(ROOT/'AddLarge_pop_PIT_v57.py').read_text()
    def change(old,new,count=1):
        nonlocal source
        assert source.count(old)==count,(old,source.count(old),count);source=source.replace(old,new)
    change('from v57_common import *','from v58_common import *')
    change("BANK='AddLarge-pop-PIT'","BANK='atomic-EA-PIT'")
    start=source.index('    bodies=');end=source.index('    rows=[]',start)
    source=source[:start]+"    bodies=[(OUT/'atomic-EA-fold'/n).read_bytes()for n in ['original-selected-XADD87.bin','candidate-selected-XADD87.bin']]\n    assert [len(b)for b in bodies]==[87,87]\n    assert read(OUT/'atomic-EA-fold/normal-compositional-contract.json')['passed']\n    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()\n    assert len(helper)==529\n"+source[end:]
    change('for n in [1024,4096]:','for n in [256,1024]:')
    change('0x8013e428','0x801f731d',4)
    change('mov ecx,49','mov ecx,87',2);change('mov ecx,43','mov ecx,87')
    anchor='    mov eax,0x2000;mov cr3,eax;'
    assert source.count(anchor)==1
    source=source.replace(anchor,'    mov esi,0x15400;mov edi,0x2f2c40;mov ecx,529;rep movsb;mov byte ptr [0x2356d7],0xc3;\n'+anchor)
    # The helper cold paths are rejecting, never native success stand-ins.
    change('mov esi,0x15000;mov edi,0x2f2c00;mov ecx,32;rep movsb;',
        'mov esi,0x15000;mov edi,0x22cb0a;mov ecx,32;rep movsb;\n    mov esi,0x15000;mov edi,0x243b2c;mov ecx,32;rep movsb;')
    change('mov [edi+20],eax;mov [edi+24],ecx;', 'mov [edi+20],eax;mov eax,[0x80098];mov [edi+24],eax;')
    old='mov eax,[0x80088];mov [edi+40],eax;mov eax,[0x400004];mov [edi+44],eax;mov eax,[0x8008c];mov [edi+48],eax;mov eax,[0x80090];mov [edi+52],eax;mov eax,[0xc0001000];mov [edi+56],eax;mov eax,[0x80094];mov [edi+60],eax;'
    new='mov eax,[0x80088];mov [edi+40],eax;mov eax,[0xc0001000];mov [edi+44],eax;mov eax,[0x8008c];mov [edi+48],eax;mov eax,[0x80090];mov [edi+52],eax;mov eax,[0x8009c];mov [edi+56],eax;mov eax,[0x80094];mov [edi+60],eax;'
    change(old,new)
    start=source.index('    invoke:push ebx;');end=source.index('    clock:xor eax',start)
    invoke='''    invoke:push ebx;push ebp;push esi;push edi;push ecx;mov [0x80060],esp;
    mov eax,[0x80084];mov [0x400000],eax;add eax,1;pushfd;pop edx;mov [0x800a0],edx;
    mov esp,0x90000800;mov eax,1;mov ecx,0x400000;mov edx,0x33445566;
    mov ebx,0x44556677;mov ebp,0x55667788;mov esi,0x66778899;mov edi,0x778899aa;
    push 2;popfd;call 0x801f731d;
    mov [0x80088],edx;mov [0x80090],esp;mov [0x80098],ecx;mov [0x8009c],eax;
    pushfd;pop edx;mov [0x8008c],edx;xor edx,[0x800a0];or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov edx,ebx;xor edx,0x44556677;or [0x8005c],edx;
    mov edx,ebp;xor edx,0x55667788;or [0x8005c],edx;
    mov edx,esi;xor edx,0x66778899;or [0x8005c],edx;
    mov edx,edi;xor edx,0x778899aa;or [0x8005c],edx;
    mov edx,[0x80084];xor edx,eax;or [0x8005c],edx;
    mov edx,[0x80088];xor edx,0x33445566;or [0x8005c],edx;
    mov edx,ecx;xor edx,0x400000;or [0x8005c],edx;
    mov edx,[0x80084];add edx,1;xor edx,[0x400000];or [0x8005c],edx;
    mov esp,[0x80060];pop ecx;pop edi;pop esi;pop ebp;pop ebx;ret;
'''
    source=source[:start]+invoke+source[end:]
    change('(0x15000,reject),','(0x15000,reject),(0x15400,helper),')
    change("else['whole original AddLargeInteger versus new POP epilogue']","else['Whole selected active XADD fallback plus unchanged original PrepareWrite helper']")
    change('lengths=[1024,4096]','lengths=[256,1024]')
    change('bootstrap_seed=5743','bootstrap_seed=5818')
    change('original_SUB_before_PUSHFD_FLAGS0x82_expected=True','native_XADD_defined_ADD_FLAGS_and_preserved_nonarithmetic_FLAGS_expected=True')
    change('candidate_kind="Epilogue only; second argument-pointer reload retained"','candidate_kind="18byte effective-address preparation,5instructions to3; helper/CALLPC/CPU selected suffix unchanged"')
    start=source.index("        scope='");end=source.index("',\n",start)+1
    source=source[:start]+"        scope='Complete selected87byte XADD fallback at its original virtualPC plus unchanged529byte PrepareWrite, real paging, own target and stack. Harness maps original continuation to RET. Same writable4byte RAM domain only; inclusive common init/checks; not an NT4 API or system performance result.'"+source[end:]
    change('from vm_preflight_v57 import require_idle','from vm_preflight_v58 import require_idle')
    change("    assert read(OUT/'paint-regression-resource-wait.json')['state']=='COMPLETED'\n",'')
    change('AddLarge-pop','Atomic-EA',5)
    change('v57-full-service-','v58-Atomic-EA-')
    put(ROOT/'atomic_EA_PIT_v58.py',source.encode())
    analyzer=(ROOT/'analyze_AddLarge_pop_PIT_v57.py').read_text().replace('from v57_common import *','from v58_common import *')
    analyzer=analyzer.replace("where='AddLarge-pop-PIT/'","where='atomic-EA-PIT/'")
    begin=analyzer.index("        assert row[4]==");end=analyzer.index("        a,b=events",begin)
    oracle='''        from analyze_ENTER_TF_NT4_v58 import addflags
        assert row[4]==(spec['seed']*spec['n'])&0xffffffff and row[5]==row[15]==0
        assert row[6]==0x400000 and row[7]==(spec['seed']+1)&0xffffffff
        assert row[10]==0x33445566 and row[11]&~0x60==0x600007
        assert row[12]==2|addflags(spec['seed'],1) and row[13]==0x90000800 and row[14]==spec['seed']
'''
    analyzer=analyzer[:begin]+oracle+analyzer[end:]
    analyzer=analyzer.replace('original_SUB_derived_FLAGS_and8GPR_and_stack_checked_each_call=True','original_XADD_defined_FLAGS_and8GPR_and_stack_checked_each_call=True')
    analyzer=analyzer.replace('AddLarge-pop','Atomic-EA').replace('AddLargeInteger','selected XADD fallback').replace('8GPR/SUB-FLAGS','8GPR/XADD-FLAGS')
    put(ROOT/'analyze_atomic_EA_PIT_v58.py',analyzer.encode())
    emit('atomic-EA-PIT/derivation.json',dict(time_UTC=utcnow(),preparer_sha256=sha(Path(__file__)),
        parent_fixture_sha256=sha(ROOT/'AddLarge_pop_PIT_v57.py'),parent_analyzer_sha256=sha(ROOT/'analyze_AddLarge_pop_PIT_v57.py'),
        new_fixture_sha256=sha(ROOT/'atomic_EA_PIT_v58.py'),new_analyzer_sha256=sha(ROOT/'analyze_atomic_EA_PIT_v58.py'),
        new_obligation='New18byte EA fold in an actually observed XADD fallback; full selected fallback+unchanged memory helper, not replay of prior positive epilogue or helper candidate.',
        qualification_rows=8,measurement_rows=384,lengths=[256,1024],no_CPU_experiment_started=True))
    print('New active XADD EA full-bank source/analyzer prepared;8qualification then384PIT samples',flush=True)


if __name__=='__main__':main()
