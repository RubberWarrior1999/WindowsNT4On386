"""Version a distinct full-helper paged PIT bank; never edits accepted PFN bank."""
from v57_common import *

def change(s,old,new,count=None):
    n=s.count(old);assert n>0 and(count is None or n==count),(old,n,count)
    return s.replace(old,new)

def main():
    assert read(OUT/'context-zero20/scalar-byte-summary.json')['paired_inputs']==320
    s=(ROOT/'full_service_PIT_v57.py').read_text()
    s=change(s,"BANK='full-service-PIT'","BANK='context-zero20-PIT'",1)
    s=change(s,"manifest=read(ROOT/'performance-v56/fast-PFN/candidate-manifest.json')","m=read(OUT/'context-zero20/predeclared.json');manifest=dict(original_SHA256=m['original_sha256'],candidate_SHA256=m['candidate_sha256'])",1)
    s=change(s,"bodies=[(ROOT/'performance-v56/fast-PFN'/n).read_bytes()for n in ['original-service.bin','candidate-service.bin']]","bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(OUT/'context-zero20/candidate-helper.bin').read_bytes()]",1)
    s=change(s,"assert read(OUT/'physical-alias-full/compositional-normal-relation.json')['entry_to_boundary_relational_property_in_successful_RAM_model']","assert read(OUT/'context-zero20/scalar-byte-summary.json')['paired_inputs']==320",1)
    s=change(s,'for case in range(2):','for case in range(1):',2)
    s=change(s,'346','529');s=change(s,'340','540');s=change(s,'0x801fa080','0x801f2c40')
    s=change(s,"mov esi,0x15000;mov edi,0x2f2c00;mov ecx,32;rep movsb;","mov esi,0x15000;mov edi,0x22cb0a;mov ecx,32;rep movsb;\n    mov esi,0x15000;mov edi,0x243b2c;mov ecx,32;rep movsb;",1)
    old='''invoke:push ebx;push ebp;push esi;push edi;mov [0x80060],esp;
    mov [0x400000],ecx;mov dword ptr [0xa0000870],0x203;
    mov edx,ecx;cmp dword ptr [0x80044],0;je comparand_ready;xor edx,1;
    comparand_ready:mov esp,0x90000800;mov ebp,0xa0000800;
    push edx;push 0xa1b2c3d4;push 0x400000;push 0x386ca500;
    push 2;popfd;call 0x801f2c40;
    pushfd;pop edx;xor edx,2;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov esp,[0x80060];pop edi;pop esi;pop ebp;pop ebx;ret;'''
    new='''invoke:push ebx;push ebp;push esi;push edi;push ecx;mov [0x80060],esp;
    mov [0x400000],ecx;mov eax,ecx;mov edi,0x90000800;mov ecx,8;rep stosd;mov dword ptr [0x90000820],0x202;
    mov esp,0x90000800;mov ebp,0xa0000800;
    push 4;push 0x801f7699;push 0x90000800;push 0x400000;
    push 2;popfd;call 0x801f2c40;
    pushfd;pop edx;xor edx,0x46;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov edx,ecx;xor edx,[0xc0001000];or [0x8005c],edx;
    mov edx,eax;xor edx,0x400000;or [0x8005c],edx;
    mov esp,[0x80060];pop ecx;pop edi;pop esi;pop ebp;pop ebx;ret;'''
    s=change(s,old,new,1)
    s=change(s,"['full warm private service CAS match','full warm private service CAS mismatch']","['Full resident PrepareWrite same-page user writable4-byte domain']",1)
    s=change(s,"scope='Complete actual staged warm service with real paging, CPL0 synthetic PCR/thread/trap; inclusive common caller reset/checksum/flags and stack checks. No syscall transition or whole Win32 API or Windows global speedup.'","scope='Complete actual resident PrepareWrite versus staged zero20 helper, real paging, CPL0 same-page user writable4-byte domain. Saved context=helperSP+20 as selected scalar callers. Inclusive common source-context reset/checksum/FLAGS/stack checks; no whole Win32 API or Windows global speedup.'",1)
    s=change(s,'frozen_warm_cache_one_processor=True','same_page_present_writable_no_native_MM_call=True',1)
    s=change(s,'no_native_cold_success_stub=True','no_native_MM_success_stub=True',1)
    s=change(s,"new_whole_function_method=True","new_whole_function_method=True")
    put(ROOT/'zero20_full_PIT_v57.py',s.encode())
    a=(ROOT/'analyze_full_service_PIT_v57.py').read_text().replace('full-service-PIT','context-zero20-PIT')
    a=change(a,"row[4]==(spec['seed']*spec['n'])&0xffffffff","row[4]==(0x400000*spec['n'])&0xffffffff",1)
    a=change(a,"row[7]==(0xa1b2c3d4 if spec['case']==0 else spec['seed'])and row[10]==0x202","row[7]==spec['seed']and row[10]==0x203",1)
    a=change(a,'assert len(values)==4','assert len(values)==2',1);a=change(a,'for case in range(2):','for case in range(1):',1)
    a=a.replace('2variants x2CAS outcomes','2variants x1PrepareWrite domain').replace('saved_user_CF_checked','saved_context_and_metadata_checked')
    put(ROOT/'analyze_zero20_full_PIT_v57.py',a.encode())
    emit('context-zero20/PIT-derivation.json',dict(time_UTC=utcnow(),parent_builder_sha256=sha(ROOT/'full_service_PIT_v57.py'),
        new_builder_sha256=sha(ROOT/'zero20_full_PIT_v57.py'),new_analyzer_sha256=sha(ROOT/'analyze_zero20_full_PIT_v57.py'),
        original_PFN_campaign_unchanged_and_not_replayed=True,new_complete_PrepareWrite_hypothesis=True,
        code_bytes_growth11_no_recovered_PE_bytes=True,scope='Native calibration2rows then384new samples conditional on calibration; same established gates'))
    print('New paged complete PrepareWrite zero20 PIT builder/analyzer versioned; no coordinator started',flush=True)

if __name__=='__main__':main()
