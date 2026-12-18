"""Actual model data-watch semantics for removed zero writes; own ROM/handler."""
from v57_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

def build():
    assert not(OUT/'context-zero20-DB/predeclared.json').exists();assert read(OUT/'context-zero20/native-final-frame-audit.json')['passed'];budget(8_000_000)
    setup=(OUT/'context-zero20-PIT/qualification/source.asm').read_text().split('    row_begin:')[0].replace('0x57f10001','0x57d20001')
    code=setup+'''mov word ptr [0x71000],15;mov dword ptr [0x71002],0x70000;
    lea eax,[handler];mov word ptr [0x70008],ax;shr eax,16;mov word ptr [0x7000e],ax;
    mov word ptr [0x7000a],8;mov word ptr [0x7000c],0x8e00;lidt [0x71000];
    xor eax,eax;mov dr7,eax;mov dr6,eax;
    '''
    cases=[]
    for action in range(2):
        for version in range(2):
            index=len(cases);rec=0x81000+index*256;source=0x14000+version*0x400;size=540 if version else 529
            cases.append(dict(id=index,action=action,version=version,record=rec,expected_watch_count=1 if version else 2,
                expected_context44=0x2468ace0 if action and not version else 0x13579bdf,expected_source7=0x2468ace0 if action else 0x13579bdf))
            code+=f'''mov esp,0x9f000;mov dword ptr [0x80040],{rec};mov dword ptr [{rec}],{index};mov dword ptr [{rec+4}],{version};mov dword ptr [{rec+8}],{action};
            mov esi,{source};mov edi,0x801f2c40;mov ecx,{size};rep movsb;
            mov dword ptr [0x400000],0x13579bdf;mov edi,0x90000800;mov eax,0x13579bdf;mov ecx,8;rep stosd;mov dword ptr [0x90000820],0x202;
            mov esp,0x90000800;mov ebp,0xa0000800;mov eax,0x9000079c;mov dr0,eax;xor eax,eax;mov dr6,eax;mov eax,0xd0501;mov dr7,eax;
            push 4;push 0x801f7699;push 0x90000800;push 0x400000;push 2;popfd;call 0x801f2c40;
            mov [{rec+80}],eax;mov [{rec+84}],edx;mov [{rec+88}],ecx;mov [{rec+92}],esp;pushfd;pop dword ptr [{rec+96}];cli;
            xor eax,eax;mov dr7,eax;mov esp,0x9f000;mov eax,[0x9000079c];mov [{rec+100}],eax;mov eax,[0x9000081c];mov [{rec+104}],eax;
            mov eax,[0xc0001000];mov [{rec+108}],eax;mov esi,0x90000758;mov edi,{rec+128};mov ecx,128;rep movsb;inc dword ptr [0x80004];
            '''
    code+='''mov dword ptr [0x80000],0x57d2d00d;done:hlt;jmp done;
    handler:pushad;mov ebx,[0x80040];mov eax,dr7;mov [ebx+120],eax;xor eax,eax;mov dr7,eax;
    inc dword ptr [ebx+12];mov edx,[ebx+12];cmp edx,2;ja overflow;
    dec edx;shl edx,5;lea edi,[ebx+edx+16];mov eax,[esp+32];mov [edi],eax;mov eax,[esp+40];mov [edi+4],eax;
    mov eax,dr6;mov [edi+8],eax;mov eax,[esp+28];mov [edi+12],eax;mov eax,[esp+24];mov [edi+16],eax;mov eax,[esp];mov [edi+20],eax;
    mov eax,[0x9000079c];mov [edi+24],eax;mov eax,[0x9000081c];mov [edi+28],eax;
    cmp dword ptr [ebx+12],1;jne no_edit;cmp dword ptr [ebx+8],0;je no_edit;mov dword ptr [0x9000081c],0x2468ace0;
    no_edit:xor eax,eax;mov dr6,eax;mov eax,0xd0501;mov dr7,eax;popad;iretd;
    overflow:mov dword ptr [ebx+116],1;xor eax,eax;mov dr6,eax;popad;iretd;
    '''
    raw=assemble(code,0x10000);assert len(raw)<0x4000;payload=bytearray(0xe000);payload[:len(raw)]=raw
    for at,body in [(0x14000,(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()),(0x14400,(OUT/'context-zero20/candidate-helper.bin').read_bytes())]:payload[at-0x10000:at-0x10000+len(body)]=body
    # Shared setup copies rejecting sentinels for unexpected native-MM escapes.
    reject=assemble('mov dword ptr [0x80000],0x57f1bad0;hlt;jmp $;',0x15000);payload[0x5000:0x5000+len(reject)]=reject
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00ff0f00f0df9240ff'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',31,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/'context-zero20-DB/template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom));put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/'context-zero20-DB/source.asm',code.encode());put(OUT/'context-zero20-DB/payload.bin',bytes(payload))
    emit('context-zero20-DB/predeclared.json',dict(time_UTC=utcnow(),cases=cases,ROM_sha256=sha(bios),DR0=0x9000079c,DR7=0xd0501,
        watch='Own local context44,4-byte write watch with LE; original zero+copy2events versus candidate copy1event',
        no_edit_controls_require_equal_complete128B_context_and_normal_return=True,
        first_write_intervention='On first data trap, edit own saved source word7 from13579BDF to2468ACE0, resume actual instruction state with IRETD',
        expected_edit_difference='Original later copies new source; candidate has already copied old source',
        all_event_EIP_FLAGS_DR6_EAX_ECX_EDI_and_local_source_values_recorded=True,
        original_REP_resume_PC_and_remaining_ECX_observed_not_assumed=True,
        real_paging_own_handler_stack_and_RAM_only=True,NT4_debug_handler_or_actual_silicon_not_certified=True,
        no_PIT_replay_no_OS_patch_or_admission=True))
    print('Zero20 native data-watch ROM built4cases; controls vs first-watch source edit, no NT4 debugger certificate',flush=True)

def run(name):
    from vm_preflight_v57 import require_idle
    assert experiment_window_open();folder=OUT/'context-zero20-DB'/name;assert not folder.exists()
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        require_idle('zero20-DB');budget(50_000_000);vm=folder/'vm';shutil.copytree(OUT/'context-zero20-DB/template',vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        import RF_matrix_v45 as runtime
        launch=runtime.setup(ROOT/'performance-v50/observer-r1/86Box.exe',folder,vm);plan=read(OUT/'context-zero20-DB/predeclared.json')
        def summary(data):return dict(marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records_completed=struct.unpack_from('<I',data,0x80004)[0],reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),
            processes=[],bugcheck=['0x0'],rows=[list(struct.unpack_from('<64I',data,c['record']))for c in plan['cases']])
        sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('zero20-DB-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']in ['0x57d2d00d','0x57f1bad0'],cpu_label='v57-zero20-DB')
        r=read(folder/'reports/rom/result.json');emit('context-zero20-DB/'+name+'-receipt.json',dict(time_UTC=utcnow(),result_sha256=sha(folder/'reports/rom/result.json'),plan_sha256=sha(OUT/'context-zero20-DB/predeclared.json'),
            complete=r['marker']=='0x57d2d00d',CPU=r['effective_cpu_model'],no_NT4_disks_used=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('Zero20 model DB cohort closed',r['marker'],r['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
