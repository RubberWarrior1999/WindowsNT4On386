"""Prepare WIN32K direct jump timing at observed virtual addresses. Existing model and PIT instrument."""
from lab import *
from audit_runtime_interlocked_v55 import Resident
import subprocess
require_work_window("win32k-PIT-prepare",60)
idx=read(OUT/'inline/top10.json')
c=Resident.__new__(Resident)
c.data=(ROOT/'performance-v57/context-domain-profile386-r1/reports/run/guest-ram.bin').read_bytes()
assert hashlib.sha256(c.data).hexdigest()==idx['RAM_sha256']
db=[];init='';select=''
for x in idx['rows']:
    if x['rank'] not in [4,7,9]:continue
    base=0xa0000000
    s=base+x['window_RVA'];d=base+x['selected_prefix_RVA'];m=base+x['resident_target']
    u=c.read(s-17,22);v=c.read(m,6);w=c.read(d,5)
    assert u[:17].hex()=='8b41048b590425ff7fffff81cb00800000' and u[6:].hex()==x['source_resident']
    assert u[17:]==b'\xe9'+struct.pack('<i',m-s-5)
    assert v==b'\x90\xe9'+struct.pack('<i',d-m-6) and w.hex()=='9cfa6089e5'
    assert s>>12==0xa00c3 and m>>12==d>>12==0xa0128
    new=b'\xe9'+struct.pack('<i',d-s-5)
    assert u[18:]!=new[1:] and int.from_bytes(new[1:],"little")-int.from_bytes(u[18:],"little")==27
    i=len(db)
    db.append(dict(site=hex(s),via=hex(m),dest=hex(d),entry=u.hex(),redirect=new.hex(),via_bytes=v.hex(),prefix=w.hex(),entries=x['helper_entries']))
    for addr,raw in [(s-17,u),(m,v),(d,w+bytes.fromhex('619dc3'))]:
        for j,b in enumerate(raw):init+=f'mov byte ptr [{hex(addr+j)}],{b};'
    select+=f"cmp dword ptr [0x80044],{i};jne next{i};mov dword ptr [0x800b0],{hex(s-17)};mov edx,{int.from_bytes(u[18:],'little')};test eax,eax;jz install{i};mov edx,{int.from_bytes(new[1:],'little')};install{i}:mov dword ptr [{hex(s+1)}],edx;jmp installed;next{i}:"
assert len(db)==3 and sum(x['entries']for x in db)==40482
select+='mov dword ptr [0x80000],0x57f1bad0;hlt;installed:'
def splice(text,a,b,mid):
    return text[:text.index(a)]+mid+text[text.index(b,text.index(a)):]
src=(OUT/'gap19.py').read_text()
src=splice(src,'"""','from lab import','"""WIN32K control path only. No execution of CMPXCHG or helper."""\n')
src=splice(src,'    bodies=','    # PDE0',"""    db=read(OUT/'branch-input.json')['db']
    rows=[]
    for case in range(3):
        for n in ([8] if kind=='qualification' else [256,1024]):
            for pair in range(1 if n==8 else 3):
                for order in range(1 if n==8 else 2):
                    for group in range(8):
                        for part in range(2 if n==8 else 4):
                            variant=(((part^(part>>1))&1)^order)if pair==0 else pair-1
                            rows.append(dict(id=len(rows),case=case,n=n,pair=pair,order=order,group=group,part=part,variant=variant,seed=[0,0x7fffffff,0xffffffff,0x80000000,0x5555aaaa,0x12345678,0x8000,0x7fff][group]))
    assert len(rows)*64+0x81000<0x9f000
""")
src=splice(src,'mov esi,0x15000;', 'mov eax,0x2000;mov cr3,eax;', 'mov dword ptr [0x830c],0x320003;mov dword ptr [0x84a0],0x321003;')
src=src.replace('row_begin:mov',init+'row_begin:mov')
src=splice(src,'shl eax,10;', 'mov esi,[0x80040];mov ecx,[esi+12]',select)
src=src.replace('mov eax,[0x400000];mov [edi+28]', 'mov eax,[0x400004];mov [edi+28]')
src=splice(src,'mov eax,[0x80084];mov [0x400000]', 'mov edx,esp;xor edx,0x90000800;',"""mov eax,[0x80084];mov [0x400004],eax;
    mov esp,0x90000800;mov ecx,0x400000;mov edx,0x33445566;mov ebp,0x55667788;mov esi,0x66778899;mov edi,0x778899aa;
    push 2;popfd;call dword ptr [0x800b0];
    mov [0x80088],edx;mov [0x80090],esp;mov [0x80098],ecx;mov [0x8009c],eax;pushfd;pop edx;mov [0x8008c],edx;
    mov edx,[0x80084];or edx,0x8000;pushfd;pop ecx;xor ecx,[0x8008c];and ecx,0xffffffef;or [0x8005c],ecx;
    xor edx,ebx;or [0x8005c],edx;mov edx,[0x80084];and edx,0xffff7fff;xor edx,eax;or [0x8005c],edx;
    """)
src=src.replace('mov edx,ebx;xor edx,0x44556677;or [0x8005c],edx;','').replace('mov edx,[0x80084];xor edx,eax;or [0x8005c],edx;','').replace('mov edx,ecx;xor edx,0x400000;', 'mov edx,[0x80098];xor edx,0x400000;').replace('add edx,1;xor edx,[0x400000]', 'xor edx,[0x400004]')
src=splice(src,'    reject=','        (0x18000,',"""    payload=bytearray(0xe000)
    chunks=[(0x10000,raw),
""")
src=splice(src,'case_names=', '        ROM_sha256=',"""case_names=[x['site'] for x in db],sources=db,real_paging=True,
        frozen_warm_cache_one_processor=True,IRQ_disabled=True,PIC_masked=True,
""")
src=splice(src,"        scope='","        qualification_must", """        scope='MOVs AND OR, direct versus NOP/JMP route with actual 386 PUSHFD CLI PUSHAD MOV EBP,ESP. Synthetic POPAD POPFD RET. IF0, ordinary RAM. CMPXCHG and NT4 workload excluded.',
""")
src=src.replace('atomic-EA-FLAG-gap19-PIT','win32k-redirect-PIT').replace('EA-FLAG-gap19','WIN32K-direct').replace('gap19-','win32k-')
an=(OUT/'analyze_gap19.py').read_text().replace('atomic-EA-FLAG-gap19-PIT','win32k-redirect-PIT').replace('EA-FLAG-gap19','WIN32K-direct')
an=splice(an,'        from analyze_ENTER','        a,b=events',"""        seed=spec['seed'];masked=seed&0xffff7fff;v=seed|0x8000
        assert row[4]==(masked*spec['n'])&0xffffffff and row[5]==row[15]==0
        assert row[6]==0x400000 and row[7]==seed
        assert row[10]==0x33445566 and row[11]&~0x60==0x600007
        expected=2|((v>>24)&128)|(4 if (v&255).bit_count()%2==0 else 0)
        assert row[12]&~16==expected and row[13]==0x90000800 and row[14]==masked
""")
an=an.replace('len(values)==4','len(values)==48').replace('range(1):','range(3):').replace('1candidate x4arithmetic seeds;8GPR/XADD-FLAGS','3 sites x 8 seeds x 2 routes; GPR/OR-FLAGS').replace('original_XADD_defined_FLAGS','OR_defined_FLAGS').replace('32bit_addition','32bit_logic').replace('whole_service_fixture','redirect_only_fixture').replace('full_service_result','redirect_result')
for name,t in [('branch_bank.py',src),('branch_analyze.py',an)]:
    compile(t,name,'exec');put(OUT/name,t.encode())
emit('branch-input.json',dict(db=db,ram=idx['RAM_sha256'],sha256=sha(OUT/'inline/top10.json'),scope='control routing at observed virtual addresses only',no_PE=True))
for kind in ('qualification','measurement'):
    subprocess.run([sys.executable,'-B',str(OUT/'branch_bank.py'),'build',kind],check=True,cwd=ROOT)
