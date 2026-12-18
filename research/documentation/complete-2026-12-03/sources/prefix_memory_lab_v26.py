"""CPL3 memory/#DB/#PF/COW and genuine default-16 code in private 86Box ROMs."""
import boolean_bench_v24 as b
from prefix_model_v26 import *
import struct,hashlib,statistics
BENCH=ROOT/'prefix-v26/memory-lab';S=0x70000;CODE=0x30000;REPORT_PREFIX='prefix-v26-memory-r2-'

def build():
    b.BENCH=BENCH;b.CASES=[];b.build();cases=[]
    families=[
      ('word-normal','33db668b1e83e30f','33db0fb71e83e30f',32,0x13f040,0x3f040,'none'),
      ('word-cross-page','33db668b1e83e30f','33db0fb71e83e30f',32,0x13ffff,0x3ffff,'notpresent'),
      ('word-readonly','33db668b1e83e30f','33db0fb71e83e30f',32,0x13f040,0x3f040,'readonly'),
      ('word-data-breakpoint','33db668b1e83e30f','33db0fb71e83e30f',32,0x13f040,0x3f040,'readbp'),
      ('byte-store-COW','66a240f00300','880540f00300',32,0x13f040,0x3f040,'cowstore'),
      ('byte-inc-COW','66fe06','fe4600',32,0x13f040,0x3f040,'cowinc'),
      ('FS-word','33db64668b1e83e30f','33db640fb71e83e30f',32,0x23f040,0x3f040,'none'),
      ('SS-word','33db668b5d0083e30f','33db0fb75d0083e30f',32,0x3f040,0x3f040,'none'),
      ('legacy-default16','6681e3ff0000006631c06689d8','6681e3ff0000006631c00fb6c3',16,0x13f040,0x3f040,'none'),
      ('negative-widen-read','33db668b1e83e30f','33db8b1e83e30f',32,0x13fffe,0x3fffe,'negative')]
    families=globals().get('CUSTOM_FAMILIES',families)
    for name,old,new,mode,linear,offset,scenario in families:
        for variant,raw in enumerate([old,new]):cases.append(dict(name=name,variant=variant,raw=raw,mode=mode,linear=linear,offset=offset,scenario=scenario,timing=name in globals().get('TIMING_FAMILY_NAMES',set())))
    for block in range(16 if globals().get('INCLUDE_LEGACY_TIMING',True) else 0):
        variant=(block^(block>>1))&1;body=bytes.fromhex('6689d8' if variant==0 else '0fb6c3');raw=bytes.fromhex('6681e3ff0000006631c0b98813')+body*16+bytes.fromhex('4975cd')
        # MOV CX,5000 is three bytes: B9 88 13. Loop body (16*3)+DEC+JNZ=51.
        assert raw[10:13]==bytes.fromhex('b98813')
        cases.append(dict(name='legacy-PIT-copy',variant=variant,raw=raw.hex(),mode=16,linear=0x13f040,offset=0x3f040,scenario='timer',timing=True,operations=80000))
    a=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov [{S+64}],edx;cli;cld;mov esp,0x90000;
    mov edi,0x1e018;mov eax,0xffff;stosd;mov eax,0x00cffa00;stosd;
    mov eax,0xffff;stosd;mov eax,0x00cff210;stosd;
    mov eax,0x80000067;stosd;mov eax,0x00008906;stosd;
    mov eax,0xffff;stosd;mov eax,0x0000fa03;stosd;
    mov eax,0xffff;stosd;mov eax,0x00cff220;stosd;
    mov eax,0xffff;stosd;mov eax,0x00cff200;stosd;lgdt [gdtdesc];
    xor eax,eax;mov edi,0x68000;mov ecx,1024;rep stosd;mov dword ptr [0x68004],0x98000;mov word ptr [0x68008],16;mov word ptr [0x68066],104;mov ax,40;ltr ax;
    mov eax,fatal;call vector;mov edi,0x60000;mov ecx,256;fillidt:mov [edi],eax;mov [edi+4],edx;add edi,8;loop fillidt;
    mov eax,debug;call vector;mov [0x60008],eax;mov [0x6000c],edx;
    mov eax,pagefault;call vector;mov [0x60070],eax;mov [0x60074],edx;
    mov eax,userreturn;call vector;or edx,0x6000;mov [0x60400],eax;mov [0x60404],edx;lidt [idtdesc];
    xor eax,eax;mov edi,0x50000;mov ecx,1024;rep stosd;mov dword ptr [0x50000],0x51007;
    mov edi,0x51000;mov eax,3;mov ecx,1024;initpt:stosd;add eax,4096;loop initpt;
    mov dword ptr [0x510c0],0x30007;mov dword ptr [0x51a00],0x280007;
    mov eax,0x50000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;jmp paged;
    paged:mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;mov dword ptr [{S}],0x26db0001;'''
    for n,c in enumerate(cases):
        raw=bytes.fromhex(c['raw']);data=raw+bytes.fromhex('cd80');data+=bytes(-len(data)%4);linear=c['linear'];page=linear&~4095;nextpage=(linear+3)&~4095;buffer=0x71000+n*0x400;info=0x7b000+n*32;bp=0x70001 if c['scenario']=='readbp' else 0x10001 if c['scenario']=='cowstore' else 1 if c['scenario']=='execbp' else 0
        c.update(buffer=buffer,info=info)
        a+=f'''mov ax,16;mov ds,ax;mov es,ax;mov esp,0x90000;xor eax,eax;mov dr7,eax;
        mov dword ptr [{0x51000+(page>>12)*4}],{page|7};mov dword ptr [{0x51000+(nextpage>>12)*4}],{nextpage|7};mov dword ptr [0x510f0],{page|3};
        mov eax,cr3;mov cr3,eax;mov dword ptr [{linear}],0x12341234;
        mov dword ptr [{S+8}],{len(raw)};mov dword ptr [{S+12}],{int(c['scenario'] in ['cowstore','cowinc'])};mov dword ptr [{S+16}],{buffer};mov dword ptr [{S+20}],0;mov dword ptr [{S+24}],{linear};mov dword ptr [{S+28}],{bp};mov dword ptr [{S+32}],after{n};'''
        for off in range(0,len(data),4):a+=f'mov dword ptr [{CODE+off}],{int.from_bytes(data[off:off+4],"little")};'
        if c['scenario'] in ['readonly','cowstore','cowinc']:a+=f'mov dword ptr [{0x51000+(page>>12)*4}],{page|5};'
        if c['scenario'] in ['notpresent','negative']:a+=f'mov dword ptr [{0x51000+((page+4096)>>12)*4}],0;'
        watch=CODE if c['scenario']=='execbp' else linear
        a+=f'''mov eax,cr3;mov cr3,eax;mov eax,{watch};mov dr0,eax;mov eax,{bp};mov dr7,eax;xor eax,eax;mov dr6,eax;'''
        if c['timing']:a+=f'call clock;mov [{S+36}],eax;'
        tf=not c['timing'] and c['scenario'] not in ['readbp','cowstore','execbp'];flags=0xcd7|(0x100 if tf else 0);cs=0x33 if c['mode']==16 else 0x1b;ip=0 if c['mode']==16 else CODE
        hook=globals().get('CASE_SETUP')
        if hook:a+=hook(n,c)
        regs=globals().get('CASE_REGISTERS',lambda c:dict(ebx=0xdeadbeef,ebp=c['offset'],esi=c['offset']))(c)
        a+=f'''mov eax,0x23;mov ds,ax;mov es,ax;mov eax,0x3b;mov fs,ax;
        push 0x43;push 0x280000;push {flags};push {cs};push {ip};
        mov eax,0x12345678;mov ecx,0x891abcde;mov edx,0x76543210;mov ebx,{regs['ebx']};mov ebp,{regs['ebp']};mov esi,{regs['esi']};mov edi,0x3456789a;iretd;
        after{n}:cli;cld;mov eax,[{S+20}];mov [{info}],eax;mov eax,[{S+44}];mov [{info+4}],eax;mov eax,[{linear}];mov [{info+8}],eax;mov eax,[{0x3c000+(linear&4095)}];mov [{info+12}],eax;'''
        if c['timing']:a+=f'call clock;mov edx,[{S+36}];sub edx,eax;and edx,65535;mov [{info+16}],edx;'
        a+=f'mov dword ptr [{S+4}],{n+1};'
    a+=f'''mov dword ptr [{S}],0x26dbd00d;stop:hlt;jmp stop;
    vector:mov edx,eax;and eax,65535;or eax,0x80000;and edx,0xffff0000;or edx,0x8e00;ret;
    debug:pushad;test byte ptr [esp+36],3;jnz userdebug;and dword ptr [esp+40],0xfffffeff;popad;iretd;userdebug:mov ax,16;mov ds,ax;mov es,ax;cld;mov edi,[{S+16}];mov dword ptr [edi],1;
    mov eax,[esp+32];cmp dword ptr [esp+36],0x33;je dbip;sub eax,{CODE};dbip:mov [edi+4],eax;mov eax,[esp+40];mov [edi+8],eax;mov dword ptr [edi+12],0;mov dword ptr [edi+16],0;
    mov eax,dr6;and eax,0xe00f;mov [edi+20],eax;mov eax,[esp+44];mov [edi+40],eax;mov eax,[esp+36];mov [edi+56],eax;mov eax,[esp+48];mov [edi+60],eax;call regs;
    add dword ptr [{S+16}],64;inc dword ptr [{S+20}];mov eax,[edi+4];cmp eax,[{S+8}];jb dbleave;and dword ptr [esp+40],0xfffffeff;
    dbleave:xor eax,eax;mov dr6,eax;mov dr7,eax;mov ax,0x23;mov ds,ax;mov es,ax;popad;iretd;
    pagefault:pushad;mov ax,16;mov ds,ax;mov es,ax;cld;xor eax,eax;mov dr7,eax;mov edi,[{S+16}];mov dword ptr [edi],14;
    mov eax,[esp+36];cmp dword ptr [esp+40],0x33;je pfip;sub eax,{CODE};pfip:mov [edi+4],eax;mov eax,[esp+44];mov [edi+8],eax;mov eax,cr2;mov [edi+12],eax;mov eax,[esp+32];mov [edi+16],eax;mov eax,dr6;and eax,0xe00f;mov [edi+20],eax;
    mov eax,[esp+48];mov [edi+40],eax;mov eax,[esp+40];mov [edi+56],eax;mov eax,[esp+52];mov [edi+60],eax;call regs;add dword ptr [{S+16}],64;inc dword ptr [{S+20}];
    test dword ptr [esp+32],1;jz pfnormal;
    mov esi,[{S+24}];and esi,0xfffff000;mov edi,0x3d000;mov ecx,1024;.byte 0xf3,0xa5;
    mov eax,[{S+24}];shr eax,12;mov dword ptr [eax*4+0x51000],0x3d007;jmp pfready;
    pfnormal:mov eax,cr2;mov edx,eax;and edx,0xfffff000;or edx,7;shr eax,12;mov [eax*4+0x51000],edx;
    pfready:mov eax,cr3;mov cr3,eax;mov eax,[{S+28}];mov dr7,eax;mov ax,0x23;mov ds,ax;mov es,ax;popad;add esp,4;iretd;
    regs:mov eax,[esp+32];mov [edi+24],eax;mov eax,[esp+28];mov [edi+28],eax;mov eax,[esp+24];mov [edi+32],eax;mov eax,[esp+20];mov [edi+36],eax;mov eax,[esp+12];mov [edi+44],eax;mov eax,[esp+8];mov [edi+48],eax;mov eax,[esp+4];mov [edi+52],eax;ret;
    userreturn:pushad;mov ax,16;mov ds,ax;mov es,ax;xor eax,eax;mov dr7,eax;mov eax,[esp+28];mov [{S+44}],eax;mov esp,0x90000;jmp dword ptr [{S+32}];
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;
    fatal:mov ax,16;mov ds,ax;mov dword ptr [{S}],0x26dbbad0;mov eax,cr2;mov [{S+48}],eax;cli;hlt;jmp fatal;
    idtdesc:.word 2047;.long 0x60000;gdtdesc:.word 71;.long 0x1e000;'''
    transform=globals().get('PROGRAM_TRANSFORM')
    if transform:a=transform(a)
    (BENCH/'program.asm').write_text(a)
    payload=bytearray(core.assemble(a,0x10000));assert len(payload)<0xe000;size=len(payload);payload+=bytes(0xe000-len(payload))+bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00')
    manifest=json.loads((BENCH/'manifest.json').read_text());manifest.update(cases=cases,assembly=a,code_size=size,positive_families=len(families)-1,scope='CPL3, genuine default-16 CS, distinct DS/FS/SS bases, real write-protection COW fault/copy/retry, word access spanning an absent page, and a deliberately invalid widened-load control.')
    for profile in b.PROFILES:
        p=next((BENCH/profile['name']/'roms/machines').rglob('*.bin'));rom=bytearray(p.read_bytes()[:65536]);rom[0x1000:0x1000+len(payload)]=payload;p.write_bytes(bytes(rom) if profile['machine']=='asus386' else bytes(rom)*2);manifest['rom_sha256']=hashlib.sha256(rom).hexdigest()
    (BENCH/'manifest.json').write_text(json.dumps(manifest,indent=2)+'\n');print('CPL3 memory/legacy ROM built',size,flush=True)

def summary(data):
    marker,completed=struct.unpack_from('<II',data,S);meta=json.loads((BENCH/'manifest.json').read_text());cases=[]
    if marker==0x26dbd00d:
        for c in meta['cases']:
            info=list(struct.unpack_from('<8I',data,c['info']));n=info[0];assert n<=16
            events=[list(struct.unpack_from('<16I',data,c['buffer']+64*k)) for k in range(n)];cases.append(dict(**c,info_values=info,events=events))
    return dict(processes=[],bugcheck=['0x0'],benchmark_marker=hex(marker),completed_cases=completed,reset_EDX_signature=hex(struct.unpack_from('<I',data,S+64)[0]),cases=cases,fatal_CR2=hex(struct.unpack_from('<I',data,S+48)[0]))

def run(name):
    import boot_86box_private_v14 as private
    sys.argv=[sys.argv[0],globals().get('REPORT_PREFIX','prefix-v26-memory-')+name,'60'];private.main(vm_dir=BENCH/name,summary_fn=summary,stop_when=lambda r:r['benchmark_marker'] in ['0x26dbd00d','0x26dbbad0'],cpu_label=name)

def analyze():
    results=[];timing=[]
    for profile in b.PROFILES:
        path=ROOT/'reports'/(REPORT_PREFIX+profile['name'])/'result.json';r=json.loads(path.read_text());assert r['benchmark_marker']=='0x26dbd00d',(profile['name'],r['benchmark_marker'],r.get('fatal_CR2'));assert r['completed_cases']==36
        cs={(x['name'],x['variant']):x for x in r['cases'] if not x['timing']}
        for name in [x[0] for x in families_for_analysis()]:
            old,new=cs[name,0],cs[name,1]
            if name=='negative-widen-read':
                assert not any(e[0]==14 for e in old['events']) and any(e[0]==14 for e in new['events']);continue
            assert old['events']==new['events'],(profile['name'],name,old['events'],new['events'])
            assert old['info_values'][1:4]==new['info_values'][1:4],(profile['name'],name,'result/COW backing')
            if name in ['byte-store-COW','byte-inc-COW']:assert any(e[0]==14 and e[4]==7 for e in old['events']) and old['info_values'][2]!=old['info_values'][3]
            if name=='word-cross-page':assert any(e[0]==14 and e[10]==0x280000 for e in old['events'])
        samples=[x for x in r['cases'] if x['timing']];aa=[x['info_values'][4] for x in samples if x['variant']==0];bb=[x['info_values'][4] for x in samples if x['variant']==1];saved=(statistics.median(aa)-statistics.median(bb))*profile['speed']/(1193182*80000)
        timing.append(dict(cpu=profile['name'],old_ticks=aa,new_ticks=bb,emulated_cycles_saved=saved,default_CS_bits=16,operations_per_sample=80000))
        results.append(dict(cpu=profile['name'],passed=True,CPL3_COW_faults=True,distinct_DS_FS_SS=True,default16_traces_equal=True,word_memory_contexts_equal=True,hardware_data_breakpoint_observed=bool(cs['word-data-breakpoint',0]['events'])))
    (BENCH/'tests.json').write_text(json.dumps(dict(passed=True,profiles=results,legacy_timing=timing,total_cases=144,scope='Unedited architectural resumes; output contexts, memory/backing data and access failures compared. Execution/data breakpoint coverage is reported explicitly; native >=486 integration remains original.'),indent=2)+'\n');print('Memory/COW/default16 tests passed on four profiles',flush=True)

def families_for_analysis():return [(x,) for x in ['word-normal','word-cross-page','word-readonly','word-data-breakpoint','byte-store-COW','byte-inc-COW','FS-word','SS-word','legacy-default16','negative-widen-read']]

if __name__=='__main__':
    if len(sys.argv)==1:build()
    elif sys.argv[1]=='analyze':analyze()
    else:run(sys.argv[1])
