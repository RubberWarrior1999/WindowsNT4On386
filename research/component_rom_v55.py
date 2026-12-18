"""Private diskless 386 component PIT experiment; preserves native NT4 and OS cohorts."""
from v55_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import shutil,contextlib

PLAN=OUT/'native-components/PIT-predeclared.json'

def build():
    assert not PLAN.exists();budget(8_000_000)
    rows=[]
    for case in range(3):
        for n in [1024,4096]:
            for pair in range(3):
                for order in range(2):
                    for group in range(8):
                        for part in range(4):
                            variant=(((part^(part>>1))&1)^order)if pair==0 else 0 if pair==1 else 1
                            rows.append(dict(id=len(rows),case=case,n=n,pair=pair,order=order,group=group,part=part,variant=variant,
                                physical_address=0x81000+len(rows)*64))
    assert len(rows)==1152
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    add_old=(OUT/'native-components/AddLarge-original.bin').read_bytes();add_new=(OUT/'native-components/AddLarge-without-reload.bin').read_bytes()
    cpu_old=image.get_data(0xf2b90,110)
    cpu_new=assemble('pushfd;cmp byte ptr [0x80060],1;jne cold;pop esi;xor ecx,ecx;mov eax,1;ret;cold:popfd;jmp 0x14400;',0x14600)
    # Timing body resides in ordinary low RAM, flat CPL0, paging off.
    code=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;cli;cld;
    mov [0x80038],edx;mov dword ptr [0x80000],0x55c00001;mov dword ptr [0x80004],0;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;
    mov word ptr [0x71000],15;mov dword ptr [0x71002],0x70000;
    lea eax,[db_handler];mov word ptr [0x70008],ax;shr eax,16;mov word ptr [0x7000e],ax;
    mov word ptr [0x7000a],8;mov word ptr [0x7000c],0x8e00;lidt [0x71000];
    mov dword ptr [0x80040],0x18000;
    row_begin:mov esi,[0x80040];mov eax,[esi];mov [0x80044],eax;mov edi,[esi+4];mov [0x80048],edi;
    mov byte ptr [0x80060],1;cmp eax,2;jne cache_ready;mov byte ptr [0x80060],0;
    cache_ready:mov ebx,0x14400;cmp dword ptr [esi+8],0;je selected;mov ebx,0x14600;
    selected:cmp eax,1;jne warmed_select;mov ebx,0x14000;cmp dword ptr [esi+8],0;je warmed_select;mov ebx,0x14200;
    warmed_select:mov edi,8;warm_loop:call invoke;dec edi;jnz warm_loop;
    mov dword ptr [0x78000],0;mov dword ptr [0x78004],0;mov dword ptr [0x80058],0;
    call clock;mov [0x8004c],eax;measure_begin:mov edi,dword ptr [0x80048];
    hot_loop:call invoke;add dword ptr [0x80058],eax;dec edi;jnz hot_loop;
    measure_end:call clock;mov [0x80050],eax;mov edx,[0x8004c];sub edx,eax;and edx,65535;
    mov edi,[0x80004];shl edi,6;add edi,0x81000;mov [edi],edx;mov eax,[0x80048];mov [edi+4],eax;
    mov eax,[0x80044];mov [edi+8],eax;mov esi,[0x80040];mov eax,[esi+8];mov [edi+12],eax;
    mov eax,[0x80058];mov [edi+16],eax;mov eax,[0x78000];mov [edi+20],eax;mov eax,[0x78004];mov [edi+24],eax;
    mov eax,[0x8004c];mov [edi+32],eax;mov eax,[0x80050];mov [edi+36],eax;
    inc dword ptr [0x80004];add dword ptr [0x80040],16;cmp dword ptr [0x80004],{len(rows)};jb row_begin;
    mov byte ptr [0x80060],1;mov dword ptr [0x80064],0;mov eax,0x80060;mov dr0,eax;mov eax,0x30401;mov dr7,eax;call 0x14400;xor eax,eax;mov dr7,eax;
    mov dword ptr [0x80064],1;mov eax,0x80060;mov dr0,eax;mov eax,0x30401;mov dr7,eax;call 0x14600;xor eax,eax;mov dr7,eax;
    mov dword ptr [0x80064],2;push 0x78010;push 0;push 1;push 0x78000;mov eax,esp;mov dr0,eax;mov eax,0xf0401;mov dr7,eax;call 0x14000;xor eax,eax;mov dr7,eax;
    mov dword ptr [0x80064],3;push 0x78010;push 0;push 1;push 0x78000;mov eax,esp;mov dr0,eax;mov eax,0xf0401;mov dr7,eax;call 0x14200;xor eax,eax;mov dr7,eax;
    mov dword ptr [0x80000],0x55c0d00d;done:hlt;jmp done;
    invoke:cmp dword ptr [0x80044],1;jne invoke_cpu;push 0x78010;push 0;push 1;push 0x78000;call ebx;ret;
    invoke_cpu:call ebx;ret;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;
    db_handler:pushad;mov ebx,[0x80064];inc dword ptr [0x80080+ebx*4];mov eax,dr6;mov [0x800c0+ebx*4],eax;
    mov eax,[esp+32];mov [0x800a0+ebx*4],eax;xor eax,eax;mov dr6,eax;popad;iretd;'''
    raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000)
    for at,data in[(0x10000,raw),(0x14000,add_old),(0x14200,add_new),(0x14400,cpu_old),(0x14600,cpu_new),
        (0x18000,b''.join(struct.pack('<4I',r['case'],r['n'],r['variant'],0)for r in rows))]:
        payload[at-0x10000:at-0x10000+len(data)]=data
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',23,0x1e000)
    rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/'native-components/PIT-ROM-template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin'
    put(bios,bytes(rom));put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    ops=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,0x10000))
    begin=next(i for i in ops if i.mnemonic=='mov'and i.op_str=='edi, dword ptr [0x80048]')
    afterloop=next(i.address+i.size for i in ops if i.mnemonic=='jne'and i.operands if False)if False else None
    hotcall=next(i for i in ops if i.address==begin.address+begin.size)
    assert hotcall.mnemonic=='call'
    end=next(ops[k+2]for k,i in enumerate(ops)if i.mnemonic=='dec'and i.op_str=='edi'and k+2<len(ops)and ops[k+1].mnemonic=='jne'and ops[k+1].op_str==hex(hotcall.address))
    assert end.mnemonic=='call'
    put(OUT/'native-components/PIT-boundary-targets.txt',''.join(f'{i.address:x} {i.size} 5 0 32 {i.bytes.hex()}\n'for i in[begin,end]).encode())
    put(OUT/'native-components/PIT-ROM.asm',code.encode());put(OUT/'native-components/PIT-ROM-payload.bin',bytes(payload))
    emit('native-components/PIT-predeclared.json',dict(rows=rows,case_names=['CPU detector cache1','Native AddLarge redundant reload','CPU detector cache0 cold overhead'],
        expected_records=len(rows),body_addresses=dict(AddLarge_original=0x14000,AddLarge_candidate=0x14200,CPU_original=0x14400,CPU_candidate=0x14600),
        CPU_candidate_bytes=cpu_new.hex(),source_NT4_kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),
        CPU='am386dx 40MHz interpreter; actual model and bus must be read from owned child',
        frequency=1193182,measures='PIT loop inclusive of common invoke/checksum/control; no NT4 or kernel API timing',
        interrupts_disabled=True,ordinary_low_RAM=True,paging=False,private_copy_only=True,
        lengths=[1024,4096],groups_per_order=8,orders=['ABBA','BAAB'],pairs=['A/B','A/A','B/B'],
        gate=dict(median_saving_over_cycles=1,lower_bootstrap95_over_cycles=1,positive_fraction_at_least=.9,AA_and_BB_absolute_p95_below_half_AB=True),
        bootstrap_seed=5501024,bootstrap_draws=10000,all_samples_extremes_retained=True,
        cold_case_reports_overhead_without_claiming_saving=True,
        PIT_wrap_and_clock_check='Each block model-TSC boundary delta agrees with PIT within max250cycles or2pct; bounded boundary trace, not per-operation trace',
        boundaries=[dict(pc=i.address,bytes=i.bytes.hex())for i in[begin,end]],
        debug_negative_predeclared=dict(CPU_cache_watch_expected_counts=[0,1],AddLarge_argument_watch_expected_counts=[2,1],
            differing_counts_block_unconditional_debug_equivalence=True),
        ROM_sha256=sha(bios),payload_sha256=sha(OUT/'native-components/PIT-ROM-payload.bin'),
        no_candidate_admission_or_system_speedup_from_component_measurement=True))
    print('Component ROM prepared:',len(rows),'PIT samples, four hardware-watch negatives, two bounded clock boundaries per block',flush=True)

def run(name):
    from vm_preflight_v55 import require_idle
    require_idle('component-ROM');assert not LOCK.exists()and not deadline_reached();budget(12_000_000)
    plan=read(PLAN);folder=OUT/'native-components'/name;assert not folder.exists();folder.mkdir()
    vm=folder/'vm';shutil.copytree(OUT/'native-components/PIT-ROM-template',vm);(folder/'reports').mkdir()
    for key in list(os.environ):
        if key.startswith('NT4_'):os.environ.pop(key)
    os.environ['NT4_V49_TARGETS']=str(OUT/'native-components/PIT-boundary-targets.txt')
    os.environ['NT4_V49_TRACE']=str(folder/'PIT-boundaries.jsonl')
    import RF_matrix_v45 as runtime
    exe=ROOT/'performance-v50/observer-r1/86Box.exe';launch=runtime.setup(exe,folder,vm)
    def summary(data):
        marker,count=struct.unpack_from('<2I',data,0x80000)
        r=dict(marker=hex(marker),records_completed=count,processes=[],bugcheck=['0x0'],
            reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]))
        if marker==0x55c0d00d:
            r.update(rows=[list(struct.unpack_from('<16I',data,0x81000+i*64))for i in range(plan['expected_records'])],
                debug_counts=list(struct.unpack_from('<4I',data,0x80080)),debug_EIPs=list(struct.unpack_from('<4I',data,0x800a0)),
                debug_DR6=list(struct.unpack_from('<4I',data,0x800c0)))
        return r
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:
        sys.argv=[sys.argv[0],'rom','150']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x55c0d00d',cpu_label='v55-component-ROM')
    finally:LOCK.unlink()
    result=read(folder/'reports/rom/result.json');assert result['marker']=='0x55c0d00d'
    emit('native-components/'+name+'-run-receipt.json',dict(result_sha256=sha(folder/'reports/rom/result.json'),
        boundary_trace_sha256=sha(folder/'PIT-boundaries.jsonl'),plan_sha256=sha(PLAN),NT4_or_disks_used=False,
        CPU=result['effective_cpu_model'],ROM_sha256=sha(next((vm/'roms/machines/asus386').glob('*.bin')))))
    print('Diskless component ROM completed:',name,result['records_completed'],'records; debug counts',result['debug_counts'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
