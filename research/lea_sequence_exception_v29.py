"""Real 86Box #DB/#PF experiment; TF, execution breakpoint, fetch fault/resume.

Three variants use the SAME executable address and stack. Full GPRs, saved
EFLAGS, EIP, CS/SS, DR6, CR2/error are captured by actual protected-mode handlers.
"""
import boolean_bench_v24 as b
from boolean_v24 import *
import hashlib,struct
BENCH=ROOT/'lea-sequence-v29/exceptions'
BASE=0x30000;PTE=0x510c0;STATE=0x70000
VARIANTS=[bytes.fromhex('8d43008d400285c0'),bytes.fromhex('8d430285c0'),bytes.fromhex('8d04238d400285c0')]

def build():
    b.BENCH=BENCH;b.CASES=[];b.build()
    code=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;
    mov [{STATE+64}],edx;cli;cld;mov esp,0x90000;
    mov eax,fatal;mov edx,eax;and eax,65535;or eax,0x80000;and edx,0xffff0000;or edx,0x8e00;
    mov edi,0x60000;mov ecx,256;idtloop:mov [edi],eax;mov [edi+4],edx;add edi,8;loop idtloop;
    mov eax,debug;call vector;mov [0x60008],eax;mov [0x6000c],edx;
    mov eax,pagefault;call vector;mov [0x60070],eax;mov [0x60074],edx;
    lidt [descriptor];xor eax,eax;mov edi,0x50000;mov ecx,1024;rep stosd;
    mov dword ptr [0x50000],0x51003;mov edi,0x51000;mov eax,3;mov ecx,1024;
    ptloop:stosd;add eax,4096;loop ptloop;mov eax,0x50000;mov cr3,eax;
    mov eax,cr0;or eax,0x80000000;mov cr0,eax;jmp paging;
    paging:mov dword ptr [{STATE}],0x25db0001;'''
    cases=[]
    for variant,raw in enumerate(VARIANTS):
        for mode in [1,2,3]:
            n=len(cases);buffer=0x71000+n*0x800;counter=0x70900+n*4
            code+=f'''mov esp,0x90000;mov dword ptr [{BASE}],{int.from_bytes(raw[:4],'little')};mov dword ptr [{BASE+4}],{int.from_bytes(raw[4:],'little')};mov byte ptr [{BASE+len(raw)}],0xc3;
            mov eax,cr3;mov cr3,eax;mov dword ptr [{STATE+8}],{variant};mov dword ptr [{STATE+12}],{mode};
            mov dword ptr [{STATE+16}],{buffer};mov dword ptr [{STATE+20}],0;mov dword ptr [{STATE+72}],{len(raw)};
            xor eax,eax;mov dr6,eax;mov dr7,eax;'''
            if mode==3:code+=f'mov eax,{BASE+3};mov dr0,eax;mov eax,1;mov dr7,eax;'
            code+=f'''mov eax,0x12345678;mov ecx,0x891abcde;mov edx,0x76543210;mov ebx,0xdeadbeef;
            mov ebp,0x23456789;mov esi,0x87654321;mov edi,0x3456789a;
            push {0xcd7|(0x100 if mode!=3 else 0)};popfd;call {BASE};
            cli;cld;xor eax,eax;mov dr7,eax;mov eax,[{STATE+20}];mov [{counter}],eax;mov dword ptr [{STATE+4}],{n+1};'''
            cases.append(dict(variant=variant,mode=mode,buffer=buffer,counter=counter))
    code+=f'''mov dword ptr [{STATE}],0x24b0d00d;stop:hlt;jmp stop;
    vector:mov edx,eax;and eax,65535;or eax,0x80000;and edx,0xffff0000;or edx,0x8e00;ret;
    debug:pushad;cld;mov edi,[{STATE+16}];mov dword ptr [edi],1;
    mov eax,[esp+32];sub eax,{BASE};mov [edi+4],eax;mov eax,[esp+40];mov [edi+8],eax;
    mov dword ptr [edi+12],0;mov dword ptr [edi+16],0;mov eax,dr6;and eax,0xe00f;mov [edi+20],eax;mov eax,dr7;mov [edi+64],eax;
    mov eax,[esp+36];mov [edi+56],eax;mov eax,ss;mov [edi+60],eax;
    call registers_db;add dword ptr [{STATE+16}],68;inc dword ptr [{STATE+20}];
    xor eax,eax;mov dr6,eax;mov dr7,eax;
    cmp dword ptr [{STATE+12}],3;je dbexit;
    mov eax,[{STATE+72}];add eax,{BASE};cmp dword ptr [esp+32],eax;jb more;
    and dword ptr [esp+40],0xfffffeff;
    more:cmp dword ptr [{STATE+12}],2;jne dbexit;
    and dword ptr [{PTE}],0xfffffffe;mov eax,cr3;mov cr3,eax;
    dbexit:popad;iretd;
    pagefault:pushad;cld;mov edi,[{STATE+16}];mov dword ptr [edi],14;
    mov eax,[esp+36];sub eax,{BASE};mov [edi+4],eax;mov eax,[esp+44];mov [edi+8],eax;
    mov eax,cr2;sub eax,{BASE};mov [edi+12],eax;mov eax,[esp+32];mov [edi+16],eax;
    mov eax,dr6;and eax,0xe00f;mov [edi+20],eax;mov eax,dr7;mov [edi+64],eax;mov eax,[esp+40];mov [edi+56],eax;mov eax,ss;mov [edi+60],eax;
    call registers_pf;add dword ptr [{STATE+16}],68;inc dword ptr [{STATE+20}];
    or dword ptr [{PTE}],1;mov eax,cr3;mov cr3,eax;popad;add esp,4;iretd;
    registers_db:mov eax,[esp+16];add eax,12;mov [edi+40],eax;jmp regs_common;
    registers_pf:mov eax,[esp+16];add eax,16;mov [edi+40],eax;
    regs_common:mov eax,[esp+32];mov [edi+24],eax;mov eax,[esp+28];mov [edi+28],eax;
    mov eax,[esp+24];mov [edi+32],eax;mov eax,[esp+20];mov [edi+36],eax;
    mov eax,[esp+12];mov [edi+44],eax;mov eax,[esp+8];mov [edi+48],eax;mov eax,[esp+4];mov [edi+52],eax;ret;
    fatal:mov dword ptr [{STATE}],0x25dbbad0;mov eax,cr2;mov [{STATE+48}],eax;cli;hlt;jmp fatal;
    descriptor:.word 2047;.long 0x60000;'''
    payload=bytearray(core.assemble(code,0x10000));assert len(payload)<0xe000;size=len(payload);payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    manifest=json.loads((BENCH/'manifest.json').read_text());manifest.update(cases=cases,assembly=code,code_size=size,variants=[x.hex() for x in VARIANTS],experiment='Actual #DB TF, #DB execute breakpoint, #PF instruction-fetch invalidation and transparent resume; same address/stack for every variant.')
    for profile in b.PROFILES:
        path=BENCH/profile['name']/'roms/machines'/profile['machine'];romfile=next(path.glob('*.bin'));rom=bytearray(romfile.read_bytes()[:65536]);rom[0x1000:0x1000+len(payload)]=payload;romfile.write_bytes(bytes(rom) if profile['machine']=='asus386' else bytes(rom)*2);manifest['rom_sha256']=hashlib.sha256(rom).hexdigest()
    (BENCH/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print('Exception ROM built',size,flush=True)

def summary(data):
    marker,completed=struct.unpack_from('<II',data,STATE);meta=json.loads((BENCH/'manifest.json').read_text());cases=[]
    if marker==0x24b0d00d:
        for c in meta['cases']:
            n=struct.unpack_from('<I',data,c['counter'])[0];assert n<=20
            events=[list(struct.unpack_from('<17I',data,c['buffer']+68*i)) for i in range(n)];cases.append(dict(**c,events=events))
    return dict(bugcheck=['0x0'],processes=[],benchmark_marker=hex(marker),completed_cases=completed,reset_EDX_signature=hex(struct.unpack_from('<I',data,STATE+64)[0]),exception_cases=cases,fatal_CR2=hex(struct.unpack_from('<I',data,STATE+48)[0]))

def run(name):
    import boot_86box_private_v14 as private
    sys.argv=[sys.argv[0],'LEASEQ29-exceptions-'+name+'-r1','60'];private.main(vm_dir=BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker'] in ['0x24b0d00d','0x25dbbad0'],cpu_label=name)

def analyze():
    rows=[]
    for p in b.PROFILES:
        path=ROOT/'reports'/('LEASEQ29-exceptions-'+p['name']+'-r1')/'result.json';r=json.loads(path.read_text());assert r['benchmark_marker']=='0x24b0d00d',(p['name'],r['benchmark_marker'],r.get('registers'));assert r['completed_cases']==9
        cases={(c['variant'],c['mode']):c['events'] for c in r['exception_cases']}
        for mode in [1,2,3]:
            old=cases[0,mode];safe=cases[2,mode];assert old==safe,(p['name'],mode,old,safe)
            if mode!=3 or old:assert cases[1,mode]!=old,'Aggressive rewrite unexpectedly preserved full debug trace'
            if mode!=3:assert any(e[0]==1 for e in old)
            if mode==2:assert any(e[0]==14 for e in old)
        if p['name']=='am386-dx40':assert cases[0,3],'Required 386 execute breakpoint did not fire'
        rows.append(dict(cpu=p['name'],result=str(path),same_boundary_full_exception_contexts_equal=True,aggressive_rewrite_debug_counterexample=True,hardware_execution_breakpoint_observed=bool(cases[0,3]),hardware_breakpoint_limit=None if cases[0,3] else 'No execution-breakpoint event observed in this profile; not claimed as covered',exception_events_compared=sum(len(cases[0,m]) for m in [1,2,3]),passed=True))
    (BENCH/'tests.json').write_text(json.dumps(dict(passed=True,CPUs=rows,register_order=['EAX','ECX','EDX','EBX','ESP','EBP','ESI','EDI'],event_layout=['vector','EIP-relative','EFLAGS','CR2-relative','error','DR6','8 GPRs','CS','SS','DR7'],scope='Real protected-mode emulator exceptions. Transparent resumes, not arbitrary debugger edits to registers/EIP. Register-only candidate window has no data accesses; PF test forces instruction-page eviction between instructions.'),indent=2)+'\n');print('Actual exception contexts equal on four CPUs; aggressive form rejected',flush=True)

if __name__=='__main__':
    if len(sys.argv)==1:build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
