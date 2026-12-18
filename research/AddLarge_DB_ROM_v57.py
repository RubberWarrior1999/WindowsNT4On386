"""New actual #DB mechanism diagnostic, own ROM/handler/stack/objects only.

This is not the NT4 debugger handler and grants no Windows compatibility certificate.
"""
from v57_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

def build():
    assert not(OUT/'AddLarge-DB/predeclared.json').exists();budget(6_000_000)
    parent=read(ROOT/'performance-v55/native-components/AddLarge-reload-opportunity.json')
    bodies=[bytes.fromhex(parent[k])for k in ['original_bytes','candidate_bytes']]
    assert pe((REF/'sources/ntoskrnl.exe').read_bytes()).get_data(0x3e428,49)==bodies[0]
    code='''cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x57db0001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    mov word ptr [0x71000],15;mov dword ptr [0x71002],0x70000;
    lea eax,[handler];mov word ptr [0x70008],ax;shr eax,16;mov word ptr [0x7000e],ax;
    mov word ptr [0x7000a],8;mov word ptr [0x7000c],0x8e00;lidt [0x71000];
    xor eax,eax;mov dr7,eax;mov dr6,eax;
    '''
    cases=[]
    for action in range(2):
        for version in range(2):
            index=len(cases);rec=0x81000+index*128;at=0x14000+version*0x200
            cases.append(dict(id=index,action=action,version=version,record=rec,body=at,expected_debug_return_PC=at+11))
            code+=f'''mov esp,0x9f000;mov edi,{rec};mov [0x80040],edi;
            mov dword ptr [edi],{index};mov dword ptr [edi+4],{version};mov dword ptr [edi+8],{action};mov dword ptr [edi+12],0;
            mov dword ptr [0x90000],0;mov dword ptr [0x90004],0;mov dword ptr [0x90008],77;mov dword ptr [0x9000c],0;
            push 0x55555555;push 0;push 1;push 0x90000;mov [edi+32],esp;
            mov eax,esp;mov dr0,eax;xor eax,eax;mov dr6,eax;mov eax,0xf0501;mov dr7,eax;
            push 0x202;popfd;call {at};
            mov [edi+80],eax;mov [edi+84],edx;mov [edi+88],esp;pushfd;pop dword ptr [edi+92];cli;
            xor eax,eax;mov dr7,eax;mov eax,[0x90000];mov [edi+64],eax;mov eax,[0x90004];mov [edi+68],eax;
            mov eax,[0x90008];mov [edi+72],eax;mov eax,[0x9000c];mov [edi+76],eax;
            mov eax,[edi+32];mov eax,[eax];mov [edi+96],eax;inc dword ptr [0x80004];
            '''
    code+='''mov dword ptr [0x80000],0x57dbd00d;done:hlt;jmp done;
    handler:pushad;mov edi,[0x80040];mov eax,dr7;mov [edi+44],eax;xor eax,eax;mov dr7,eax;
    mov eax,dr6;mov [edi+24],eax;xor eax,eax;mov dr6,eax;inc dword ptr [edi+12];
    mov eax,[esp+32];mov [edi+16],eax;mov eax,[esp+40];mov [edi+20],eax;
    mov eax,[esp+28];mov [edi+28],eax;mov eax,[edi+32];mov edx,[eax];mov [edi+36],edx;
    cmp dword ptr [edi+8],0;je no_edit;mov dword ptr [eax],0x90008;
    no_edit:mov edx,[eax];mov [edi+40],edx;popad;iretd;
    '''
    raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000);payload[:len(raw)]=raw
    for n,b in enumerate(bodies):at=0x14000+n*0x200;payload[at-0x10000:at-0x10000+len(b)]=b
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',23,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/'AddLarge-DB/template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom))
    put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/'AddLarge-DB/source.asm',code.encode());put(OUT/'AddLarge-DB/payload.bin',bytes(payload))
    emit('AddLarge-DB/predeclared.json',dict(time_UTC=utcnow(),cases=cases,ROM_sha256=sha(bios),body_hashes=[hashlib.sha256(b).hexdigest()for b in bodies],
        purpose='Actual model 80386 exact data breakpoint and IRETD resume after first argument read; compare no-edit control vs own debugger argument edit A->B',
        DR0='address of own Addend stack argument',DR7=0xf0501,local_enable=True,LE_exact_data=True,RW0=3,LEN0_encoding=3,bytes_watched=4,
        handler_disables_watch_and_clears_DR6_before_return=True,one_expected_trap_after_first_MOV=True,
        control_expected=dict(A=1,B=77),edit_reference_expected=dict(A=0,B=1),edit_candidate_expected=dict(A=1,B=77),
        all_objects_stack_handler_ROM_owned=True,no_NT4_handler_NMI_or_actual_silicon_certificate=True,
        old_abstract_intervention_not_replayed_as_CPU_test=True,no_PIT_or_speedup_claim=True,no_system_patch_or_admission=True,
        primary_manual_sources=['https://read.seas.harvard.edu/~kohler/class/aosref/i386/s12_02.htm','https://pdos.csail.mit.edu/6.828/2017/readings/i386/s12_03.htm']))
    print('New AddLarge hardware-DB ROM predeclared:4cases, exact4byte data watch, own handler/object argument edit; no NT4 handler certificate',flush=True)

def run(name):
    from vm_preflight_v57 import require_idle
    assert experiment_window_open();folder=OUT/'AddLarge-DB'/name;assert not folder.exists()
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        require_idle('AddLarge-DB');budget(50_000_000);vm=folder/'vm';shutil.copytree(OUT/'AddLarge-DB/template',vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        import RF_matrix_v45 as runtime
        launch=runtime.setup(ROOT/'performance-v50/observer-r1/86Box.exe',folder,vm);plan=read(OUT/'AddLarge-DB/predeclared.json')
        def summary(data):return dict(marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records_completed=struct.unpack_from('<I',data,0x80004)[0],
            reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),processes=[],bugcheck=['0x0'],rows=[list(struct.unpack_from('<32I',data,c['record']))for c in plan['cases']])
        sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('AddLarge-DB-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x57dbd00d',cpu_label='v57-AddLarge-DB')
        r=read(folder/'reports/rom/result.json');emit('AddLarge-DB/'+name+'-receipt.json',dict(time_UTC=utcnow(),result_sha256=sha(folder/'reports/rom/result.json'),
            plan_sha256=sha(OUT/'AddLarge-DB/predeclared.json'),complete=r['marker']=='0x57dbd00d',CPU=r['effective_cpu_model'],no_NT4_disks_used=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('AddLarge hardware DB cohort closed',r['marker'],r['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
