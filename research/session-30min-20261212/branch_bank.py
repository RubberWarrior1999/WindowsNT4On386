"""WIN32K control path only. No execution of CMPXCHG or helper."""
from lab import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import shutil,contextlib

BANK='win32k-redirect-PIT'

def build(kind):
    assert kind in ['qualification','measurement'];where=BANK+'/'+kind
    assert not(OUT/where/'predeclared.json').exists();budget(8_000_000)
    db=read(OUT/'branch-input.json')['db']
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
    # PDE0 identity; PDE1 user; PDE512 kernel; PDE576 stack; PDE640 trap;
    # PDE644 thread; PDE768 recursive; PDE1023 PCR. Real 386 page walks.
    setup='''cli;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;cld;
    mov [0x80038],edx;mov dword ptr [0x80000],0x57f10001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    xor eax,eax;mov edi,0x2000;mov ecx,8192;rep stosd;
    mov edi,0x3000;mov eax,3;mov ecx,1024;identity:stosd;add eax,4096;loop identity;
    mov edi,0x4000;mov eax,0x100003;mov ecx,1024;kernel:stosd;add eax,4096;loop kernel;
    mov dword ptr [0x2000],0x3003;mov dword ptr [0x2004],0x5007;
    mov dword ptr [0x2800],0x4003;mov dword ptr [0x2900],0x7003;
    mov dword ptr [0x2a00],0x8003;mov dword ptr [0x2a10],0x9003;
    mov dword ptr [0x2c00],0x2003;mov dword ptr [0x2ffc],0x6003;
    mov dword ptr [0x5000],0x600007;mov dword ptr [0x67fc],0x800003;
    mov dword ptr [0x7000],0x803003;mov dword ptr [0x8000],0x802003;mov dword ptr [0x9000],0x801003;
    xor eax,eax;mov edi,0x800000;mov ecx,4096;rep stosd;
    mov dword ptr [0x800124],0xa1000000;mov byte ptr [0x800024],0;
    mov dword ptr [0x801128],0xa0000800;mov byte ptr [0x801137],1;
    mov dword ptr [0x80286c],0x1b;mov dword ptr [0x802870],0x203;
    mov byte ptr [0x24b440],1;mov byte ptr [0x2f9c90],1;mov dword ptr [0x250c10],0x7fff0000;
    mov dword ptr [0x830c],0x320003;mov dword ptr [0x84a0],0x321003;mov eax,0x2000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;
    jmp paged;paged:mov ax,24;mov fs,ax;
    mov eax,fs:[0x124];mov [0x80068],eax;mov eax,[0xc0001000];mov [0x8006c],eax;
    mov eax,[0xc0300004];mov [0x80070],eax;mov eax,[0xa1000128];mov [0x80074],eax;
    mov eax,cr0;mov [0x80078],eax;mov eax,cr3;mov [0x8007c],eax;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;
    mov dword ptr [0x80040],0x18000;
    '''
    main=f'''
    mov byte ptr [0xa00c34e0],139;mov byte ptr [0xa00c34e1],65;mov byte ptr [0xa00c34e2],4;mov byte ptr [0xa00c34e3],139;mov byte ptr [0xa00c34e4],89;mov byte ptr [0xa00c34e5],4;mov byte ptr [0xa00c34e6],37;mov byte ptr [0xa00c34e7],255;mov byte ptr [0xa00c34e8],127;mov byte ptr [0xa00c34e9],255;mov byte ptr [0xa00c34ea],255;mov byte ptr [0xa00c34eb],129;mov byte ptr [0xa00c34ec],203;mov byte ptr [0xa00c34ed],0;mov byte ptr [0xa00c34ee],128;mov byte ptr [0xa00c34ef],0;mov byte ptr [0xa00c34f0],0;mov byte ptr [0xa00c34f1],233;mov byte ptr [0xa00c34f2],234;mov byte ptr [0xa00c34f3],75;mov byte ptr [0xa00c34f4],6;mov byte ptr [0xa00c34f5],0;mov byte ptr [0xa01280e0],144;mov byte ptr [0xa01280e1],233;mov byte ptr [0xa01280e2],21;mov byte ptr [0xa01280e3],0;mov byte ptr [0xa01280e4],0;mov byte ptr [0xa01280e5],0;mov byte ptr [0xa01280fb],156;mov byte ptr [0xa01280fc],250;mov byte ptr [0xa01280fd],96;mov byte ptr [0xa01280fe],137;mov byte ptr [0xa01280ff],229;mov byte ptr [0xa0128100],97;mov byte ptr [0xa0128101],157;mov byte ptr [0xa0128102],195;mov byte ptr [0xa00c35c9],139;mov byte ptr [0xa00c35ca],65;mov byte ptr [0xa00c35cb],4;mov byte ptr [0xa00c35cc],139;mov byte ptr [0xa00c35cd],89;mov byte ptr [0xa00c35ce],4;mov byte ptr [0xa00c35cf],37;mov byte ptr [0xa00c35d0],255;mov byte ptr [0xa00c35d1],127;mov byte ptr [0xa00c35d2],255;mov byte ptr [0xa00c35d3],255;mov byte ptr [0xa00c35d4],129;mov byte ptr [0xa00c35d5],203;mov byte ptr [0xa00c35d6],0;mov byte ptr [0xa00c35d7],128;mov byte ptr [0xa00c35d8],0;mov byte ptr [0xa00c35d9],0;mov byte ptr [0xa00c35da],233;mov byte ptr [0xa00c35db],129;mov byte ptr [0xa00c35dc],75;mov byte ptr [0xa00c35dd],6;mov byte ptr [0xa00c35de],0;mov byte ptr [0xa0128160],144;mov byte ptr [0xa0128161],233;mov byte ptr [0xa0128162],21;mov byte ptr [0xa0128163],0;mov byte ptr [0xa0128164],0;mov byte ptr [0xa0128165],0;mov byte ptr [0xa012817b],156;mov byte ptr [0xa012817c],250;mov byte ptr [0xa012817d],96;mov byte ptr [0xa012817e],137;mov byte ptr [0xa012817f],229;mov byte ptr [0xa0128180],97;mov byte ptr [0xa0128181],157;mov byte ptr [0xa0128182],195;mov byte ptr [0xa00c368d],139;mov byte ptr [0xa00c368e],65;mov byte ptr [0xa00c368f],4;mov byte ptr [0xa00c3690],139;mov byte ptr [0xa00c3691],89;mov byte ptr [0xa00c3692],4;mov byte ptr [0xa00c3693],37;mov byte ptr [0xa00c3694],255;mov byte ptr [0xa00c3695],127;mov byte ptr [0xa00c3696],255;mov byte ptr [0xa00c3697],255;mov byte ptr [0xa00c3698],129;mov byte ptr [0xa00c3699],203;mov byte ptr [0xa00c369a],0;mov byte ptr [0xa00c369b],128;mov byte ptr [0xa00c369c],0;mov byte ptr [0xa00c369d],0;mov byte ptr [0xa00c369e],233;mov byte ptr [0xa00c369f],61;mov byte ptr [0xa00c36a0],75;mov byte ptr [0xa00c36a1],6;mov byte ptr [0xa00c36a2],0;mov byte ptr [0xa01281e0],144;mov byte ptr [0xa01281e1],233;mov byte ptr [0xa01281e2],21;mov byte ptr [0xa01281e3],0;mov byte ptr [0xa01281e4],0;mov byte ptr [0xa01281e5],0;mov byte ptr [0xa01281fb],156;mov byte ptr [0xa01281fc],250;mov byte ptr [0xa01281fd],96;mov byte ptr [0xa01281fe],137;mov byte ptr [0xa01281ff],229;mov byte ptr [0xa0128200],97;mov byte ptr [0xa0128201],157;mov byte ptr [0xa0128202],195;row_begin:mov esi,[0x80040];mov eax,[esi];mov [0x80044],eax;mov edi,[esi+4];mov [0x80048],edi;
    mov eax,[esi+12];mov [0x80084],eax;mov eax,[esi+8];mov [0x80064],eax;cmp dword ptr [0x80044],0;jne next0;mov dword ptr [0x800b0],0xa00c34e0;mov edx,412650;test eax,eax;jz install0;mov edx,412677;install0:mov dword ptr [0xa00c34f2],edx;jmp installed;next0:cmp dword ptr [0x80044],1;jne next1;mov dword ptr [0x800b0],0xa00c35c9;mov edx,412545;test eax,eax;jz install1;mov edx,412572;install1:mov dword ptr [0xa00c35db],edx;jmp installed;next1:cmp dword ptr [0x80044],2;jne next2;mov dword ptr [0x800b0],0xa00c368d;mov edx,412477;test eax,eax;jz install2;mov edx,412504;install2:mov dword ptr [0xa00c369f],edx;jmp installed;next2:mov dword ptr [0x80000],0x57f1bad0;hlt;installed:mov esi,[0x80040];mov ecx,[esi+12];mov dword ptr [0x8005c],0;mov edi,8;
    warm_loop:call invoke;dec edi;jnz warm_loop;mov eax,[0x8005c];mov [0x80094],eax;
    mov dword ptr [0x80058],0;mov dword ptr [0x8005c],0;
    call clock;mov [0x8004c],eax;measure_begin:mov edi,[0x80048];
    hot_loop:call invoke;add [0x80058],eax;dec edi;jnz hot_loop;
    measure_end:call clock;mov [0x80050],eax;mov edx,[0x8004c];sub edx,eax;and edx,65535;
    mov edi,[0x80004];shl edi,6;add edi,0x81000;mov [edi],edx;mov eax,[0x80048];mov [edi+4],eax;
    mov eax,[0x80044];mov [edi+8],eax;mov eax,[0x80064];mov [edi+12],eax;
    mov eax,[0x80058];mov [edi+16],eax;mov eax,[0x8005c];mov [edi+20],eax;mov eax,[0x80098];mov [edi+24],eax;
    mov eax,[0x400004];mov [edi+28],eax;mov eax,[0x8004c];mov [edi+32],eax;mov eax,[0x80050];mov [edi+36],eax;
    mov eax,[0x80088];mov [edi+40],eax;mov eax,[0xc0001000];mov [edi+44],eax;mov eax,[0x8008c];mov [edi+48],eax;mov eax,[0x80090];mov [edi+52],eax;mov eax,[0x8009c];mov [edi+56],eax;mov eax,[0x80094];mov [edi+60],eax;
    inc dword ptr [0x80004];add dword ptr [0x80040],16;cmp dword ptr [0x80004],{len(rows)};jb row_begin;
    mov dword ptr [0x80000],0x57f1d00d;done:hlt;jmp done;
    invoke:push ebx;push ebp;push esi;push edi;push ecx;mov [0x80060],esp;
    mov eax,[0x80084];mov [0x400004],eax;
    mov esp,0x90000800;mov ecx,0x400000;mov edx,0x33445566;mov ebp,0x55667788;mov esi,0x66778899;mov edi,0x778899aa;
    push 2;popfd;call dword ptr [0x800b0];
    mov [0x80088],edx;mov [0x80090],esp;mov [0x80098],ecx;mov [0x8009c],eax;pushfd;pop edx;mov [0x8008c],edx;
    mov edx,[0x80084];or edx,0x8000;pushfd;pop ecx;xor ecx,[0x8008c];and ecx,0xffffffef;or [0x8005c],ecx;
    xor edx,ebx;or [0x8005c],edx;mov edx,[0x80084];and edx,0xffff7fff;xor edx,eax;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    
    mov edx,ebp;xor edx,0x55667788;or [0x8005c],edx;
    mov edx,esi;xor edx,0x66778899;or [0x8005c],edx;
    mov edx,edi;xor edx,0x778899aa;or [0x8005c],edx;
    
    mov edx,[0x80088];xor edx,0x33445566;or [0x8005c],edx;
    mov edx,[0x80098];xor edx,0x400000;or [0x8005c],edx;
    mov edx,[0x80084];xor edx,[0x400004];or [0x8005c],edx;
    mov esp,[0x80060];pop ecx;pop edi;pop esi;pop ebp;pop ebx;ret;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;
    '''
    raw=assemble(setup+main,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000)
    chunks=[(0x10000,raw),
        (0x18000,b''.join(struct.pack('<4I',r['case'],r['n'],r['variant'],r['seed'])for r in rows))]
    for at,data in chunks:assert at+len(data)<=0x1e000;payload[at-0x10000:at-0x10000+len(data)]=data
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00ff0f00f0df9240ff'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',31,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/where/'template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom))
    put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    ops=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,0x10000))
    begin=next(i for i in ops if i.mnemonic=='mov'and i.op_str=='edi, dword ptr [0x80048]')
    hot=next(i for i in ops if i.address==begin.address+begin.size);assert hot.mnemonic=='call'
    end=next(ops[k+2]for k,i in enumerate(ops)if i.mnemonic=='dec'and i.op_str=='edi'and k+2<len(ops)and ops[k+1].mnemonic=='jne'and ops[k+1].op_str==hex(hot.address));assert end.mnemonic=='call'
    put(OUT/where/'boundaries.txt',''.join(f'{i.address:x} {i.size} 5 0 32 {i.bytes.hex()}\n'for i in [begin,end]).encode())
    put(OUT/where/'payload.bin',bytes(payload));put(OUT/where/'source.asm',(setup+main).encode())
    emit(where+'/predeclared.json',dict(time_UTC=utcnow(),kind=kind,rows=rows,expected_records=len(rows),case_names=[x['site'] for x in db],sources=db,real_paging=True,
        frozen_warm_cache_one_processor=True,IRQ_disabled=True,PIC_masked=True,
        ROM_sha256=sha(bios),payload_sha256=sha(OUT/where/'payload.bin'),boundaries=[dict(pc=i.address,bytes=i.bytes.hex())for i in [begin,end]],
        lengths=[256,1024]if kind=='measurement'else[8],frequency=1193182,bootstrap_seed=5844,bootstrap_draws=10000,
        groups_per_order=8,orders=['ABBA','BAAB'],pairs=['A/B','A/A','B/B'],
        gate=dict(median_saving_over_cycles=1,lower_bootstrap95_over_cycles=1,positive_fraction_at_least=.9,AA_BB_absolute_p95_below_half_AB=True),
        clock_gate='Boundary model delta positive below one full PIT turn, agrees PIT within max250 cycles or2pct',
        scope='MOVs AND OR, direct versus NOP/JMP route with actual 386 PUSHFD CLI PUSHAD MOV EBP,ESP. Synthetic POPAD POPFD RET. IF0, ordinary RAM. CMPXCHG and NT4 workload excluded.',
        qualification_must_pass_before_measurement=True,protected_disks_or_OS_used=False,
        no_old_campaign_replay_new_whole_function_method=True,no_admission=True))
    print('WIN32K-direct',kind,'fixture built',len(rows),'rows, main bytes',len(raw),flush=True)

def run(kind,name):
    from idle import require_idle
    assert kind in ['qualification','measurement']and experiment_window_open();require_work_window('win32k-'+kind,240,native=True)
    if kind=='measurement':assert read(OUT/BANK/'qualification/r1-analysis.json')['qualification_pass']
    where=BANK+'/'+kind;plan=read(OUT/where/'predeclared.json');folder=OUT/where/name;assert not folder.exists()
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        require_idle('WIN32K-direct-'+kind);budget(50_000_000)
        vm=folder/'vm';shutil.copytree(OUT/where/'template',vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        os.environ['NT4_V49_TARGETS']=str(OUT/where/'boundaries.txt');os.environ['NT4_V49_TRACE']=str(folder/'boundaries.jsonl')
        import RF_matrix_v45 as runtime
        launch=runtime.setup(ROOT/'performance-v50/observer-r1/86Box.exe',folder,vm)
        def summary(data):
            marker,count=struct.unpack_from('<2I',data,0x80000)
            return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),
                fixture_header=list(struct.unpack_from('<6I',data,0x80068)),processes=[],bugcheck=['0x0'],
                rows=[list(struct.unpack_from('<16I',data,0x81000+i*64))for i in range(min(count,plan['expected_records']))])
        sys.argv=[sys.argv[0],'rom','150']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('WIN32K-direct-'+kind+'-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,
                stop_when=lambda r:r['marker']in ['0x57f1d00d','0x57f1bad0'],cpu_label='S30-WIN32K-direct-'+kind)
        result=read(folder/'reports/rom/result.json')
        emit(where+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),result_sha256=sha(folder/'reports/rom/result.json'),
            plan_sha256=sha(OUT/where/'predeclared.json'),CPU=result['effective_cpu_model'],complete=result['marker']=='0x57f1d00d',
            records_completed=result['records_completed'],no_OS_or_disks=True,no_admission=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('WIN32K-direct native cohort closed:',kind,result['marker'],result['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build(sys.argv[2])
    elif sys.argv[1]=='run':run(sys.argv[2],sys.argv[3])
