"""Diskless paged whole private CAS service fixture, separate from Windows APIs.

Calls the exact complete529/529-byte bodies at their original virtual address.
Cold/native escapes are rejecting sentinels, never accepted success stubs.
"""
from v57_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import shutil,contextlib

BANK='context-zero23-PIT'

def build(kind):
    assert kind in ['qualification','measurement'];where=BANK+'/'+kind
    assert not(OUT/where/'predeclared.json').exists();budget(8_000_000)
    m=read(OUT/'context-zero23/predeclared.json');manifest=dict(original_SHA256=m['original_sha256'],candidate_SHA256=m['candidate_sha256'])
    bodies=[(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes(),(OUT/'context-zero23/candidate-helper.bin').read_bytes()]
    assert [hashlib.sha256(b).hexdigest()for b in bodies]==[manifest['original_SHA256'],manifest['candidate_SHA256']]
    assert read(OUT/'context-zero23/scalar-byte-summary.json')['paired_inputs']==320
    rows=[]
    if kind=='qualification':
        for case in range(1):
            for variant in range(2):rows.append(dict(id=len(rows),case=case,n=8,pair=0,order=0,group=0,part=variant,variant=variant,seed=0x12345678))
    else:
        for case in range(1):
            for n in [512,2048]:
                for pair in range(3):
                    for order in range(2):
                        for group in range(8):
                            for part in range(4):
                                variant=(((part^(part>>1))&1)^order)if pair==0 else 0 if pair==1 else 1
                                rows.append(dict(id=len(rows),case=case,n=n,pair=pair,order=order,group=group,part=part,variant=variant,seed=[0,0x12345678,0xffffffff,0x80000000][group%4]))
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
    mov esi,0x15000;mov edi,0x2f9f60;mov ecx,32;rep movsb;
    mov esi,0x15000;mov edi,0x2588c2;mov ecx,32;rep movsb;
    mov esi,0x15000;mov edi,0x22cb0a;mov ecx,32;rep movsb;
    mov esi,0x15000;mov edi,0x243b2c;mov ecx,32;rep movsb;
    mov eax,0x2000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;
    jmp paged;paged:mov ax,24;mov fs,ax;
    mov eax,fs:[0x124];mov [0x80068],eax;mov eax,[0xc0001000];mov [0x8006c],eax;
    mov eax,[0xc0300004];mov [0x80070],eax;mov eax,[0xa1000128];mov [0x80074],eax;
    mov eax,cr0;mov [0x80078],eax;mov eax,cr3;mov [0x8007c],eax;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;
    mov dword ptr [0x80040],0x18000;
    '''
    main=f'''
    row_begin:mov esi,[0x80040];mov eax,[esi];mov [0x80044],eax;mov edi,[esi+4];mov [0x80048],edi;
    mov eax,[esi+8];mov [0x80064],eax;shl eax,10;add eax,0x14000;mov esi,eax;
    mov edi,0x801f2c40;mov ecx,529;mov al,0x90;rep stosb;
    mov edi,0x801f2c40;mov ecx,529;cmp dword ptr [0x80064],0;je copy_body;mov ecx,529;
    copy_body:rep movsb;
    mov esi,[0x80040];mov ecx,[esi+12];mov dword ptr [0x8005c],0;mov edi,8;
    warm_loop:call invoke;dec edi;jnz warm_loop;
    mov dword ptr [0x80058],0;mov dword ptr [0x8005c],0;
    call clock;mov [0x8004c],eax;measure_begin:mov edi,[0x80048];
    hot_loop:call invoke;add [0x80058],eax;dec edi;jnz hot_loop;
    measure_end:call clock;mov [0x80050],eax;mov edx,[0x8004c];sub edx,eax;and edx,65535;
    mov edi,[0x80004];shl edi,6;add edi,0x81000;mov [edi],edx;mov eax,[0x80048];mov [edi+4],eax;
    mov eax,[0x80044];mov [edi+8],eax;mov eax,[0x80064];mov [edi+12],eax;
    mov eax,[0x80058];mov [edi+16],eax;mov eax,[0x8005c];mov [edi+20],eax;mov [edi+24],ecx;
    mov eax,[0x400000];mov [edi+28],eax;mov eax,[0x8004c];mov [edi+32],eax;mov eax,[0x80050];mov [edi+36],eax;
    mov eax,[0xa0000870];mov [edi+40],eax;mov eax,[0xc0001000];mov [edi+44],eax;
    inc dword ptr [0x80004];add dword ptr [0x80040],16;cmp dword ptr [0x80004],{len(rows)};jb row_begin;
    mov dword ptr [0x80000],0x57f1d00d;done:hlt;jmp done;
    invoke:push ebx;push ebp;push esi;push edi;push ecx;mov [0x80060],esp;
    mov [0x400000],ecx;mov eax,ecx;mov edi,0x90000800;mov ecx,8;rep stosd;mov dword ptr [0x90000820],0x202;
    mov esp,0x90000800;mov ebp,0xa0000800;
    push 4;push 0x801f7699;push 0x90000800;push 0x400000;
    push 2;popfd;call 0x801f2c40;
    pushfd;pop edx;xor edx,0x46;or [0x8005c],edx;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov edx,ecx;xor edx,[0xc0001000];or [0x8005c],edx;
    mov edx,eax;xor edx,0x400000;or [0x8005c],edx;
    mov esp,[0x80060];pop ecx;pop edi;pop esi;pop ebp;pop ebx;ret;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;
    '''
    raw=assemble(setup+main,0x10000);assert len(raw)<0x4000
    reject=assemble('mov dword ptr [0x80000],0x57f1bad0;hlt;jmp $;',0x15000)
    # Reject code must be position-independent (absolute data + local loop).
    assert len(reject)<=32
    payload=bytearray(0xe000)
    chunks=[(0x10000,raw),(0x14000,bodies[0]),(0x14400,bodies[1]),(0x15000,reject),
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
    emit(where+'/predeclared.json',dict(time_UTC=utcnow(),kind=kind,rows=rows,expected_records=len(rows),case_names=['Full resident PrepareWrite same-page user writable4-byte domain'],
        original_bytes=len(bodies[0]),candidate_bytes=len(bodies[1]),body_hashes=[hashlib.sha256(b).hexdigest()for b in bodies],
        original_virtual_address=0x801f2c40,kernel_base=0x80100000,real_pagewalk=True,recursive_PDE_index=768,
        PCR_FS_base=0xffdff000,thread=0xa1000000,trap=0xa0000800,kernel_stack=0x90000800,target=0x400000,target_PTE=0x600007,
        same_page_present_writable_no_native_MM_call=True,IRQ_disabled=True,PIC_masked=True,
        ROM_sha256=sha(bios),payload_sha256=sha(OUT/where/'payload.bin'),boundaries=[dict(pc=i.address,bytes=i.bytes.hex())for i in [begin,end]],
        lengths=[512,2048]if kind=='measurement'else[8],frequency=1193182,bootstrap_seed=5701,bootstrap_draws=10000,
        groups_per_order=8,orders=['ABBA','BAAB'],pairs=['A/B','A/A','B/B'],
        gate=dict(median_saving_over_cycles=1,lower_bootstrap95_over_cycles=1,positive_fraction_at_least=.9,AA_BB_absolute_p95_below_half_AB=True),
        clock_gate='Boundary model delta positive below one full PIT turn, agrees PIT within max250 cycles or2pct',
        scope='Complete actual resident PrepareWrite versus staged zero20 helper, real paging, CPL0 same-page user writable4-byte domain. Saved context=helperSP+20 as selected scalar callers. Inclusive common source-context reset/checksum/FLAGS/stack checks; no whole Win32 API or Windows global speedup.',
        no_native_MM_success_stub=True,unexpected_escape_rejects_fixture=True,
        qualification_must_pass_before_measurement=True,protected_disks_or_OS_used=False,
        no_old_campaign_replay_new_whole_function_method=True,no_admission=True))
    print('Whole-service',kind,'fixture built',len(rows),'rows, main bytes',len(raw),flush=True)

def run(kind,name):
    from vm_preflight_v57 import require_idle
    assert kind in ['qualification','measurement']and experiment_window_open()
    assert read(OUT/'paint-regression-resource-wait.json')['state']=='COMPLETED'
    if kind=='measurement':assert read(OUT/BANK/'qualification/r1-analysis.json')['qualification_pass']
    where=BANK+'/'+kind;plan=read(OUT/where/'predeclared.json');folder=OUT/where/name;assert not folder.exists()
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        require_idle('full-service-'+kind);budget(50_000_000)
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
            require_idle('full-service-'+kind+'-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,
                stop_when=lambda r:r['marker']in ['0x57f1d00d','0x57f1bad0'],cpu_label='v57-full-service-'+kind)
        result=read(folder/'reports/rom/result.json')
        emit(where+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),result_sha256=sha(folder/'reports/rom/result.json'),
            plan_sha256=sha(OUT/where/'predeclared.json'),CPU=result['effective_cpu_model'],complete=result['marker']=='0x57f1d00d',
            records_completed=result['records_completed'],no_OS_or_disks=True,no_admission=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('Whole-service native cohort closed:',kind,result['marker'],result['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build(sys.argv[2])
    elif sys.argv[1]=='run':run(sys.argv[2],sys.argv[3])
