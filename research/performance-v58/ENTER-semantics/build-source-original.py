"""Owned 386 primitive conformance: CPL3 ENTER/PUSH frame faults and SS repair.

Not an NT4 handler or complete ENTER20 qualification, and not a timing campaign.
"""
from v58_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

BANK='ENTER-semantics'


def desc(base,limit,access,flags):return struct.pack('<HHBBBB',limit&65535,base&65535,(base>>16)&255,access,flags|((limit>>16)&15),(base>>24)&255)


def build():
    assert resumption_verified()and not(OUT/BANK/'predeclared.json').exists();budget(8_000_000)
    old=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()[:13]
    new=(PARENT/'context-enter20/candidate-helper.bin').read_bytes()[:8]
    assert old.hex()=='5589e581eca0000000535657fc'and new.hex()=='c8a00000535657fc'
    gdt=b'\0'*8+desc(0,0xfffff,0x9a,0xc0)+desc(0,0xfffff,0x92,0xc0)+desc(0,0xfffff,0xfa,0xc0)+desc(0x600000,0xfffff,0xf2,0xc0)+desc(0,0xfffff,0xf2,0xc0)+desc(0x72000,0x67,0x89,0)
    code='''cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x58e80001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    xor eax,eax;mov edi,0x70000;mov ecx,4096;rep stosd;
    mov edi,0x72000;mov ecx,26;rep stosd;mov dword ptr [0x72004],0x9f000;mov word ptr [0x72008],16;
    mov ax,48;ltr ax;
    mov word ptr [0x71000],1031;mov dword ptr [0x71002],0x70000;
    '''
    for vector,label,attr in [(12,'fault12',0x8e00),(13,'fault13',0x8e00),(14,'fault14',0x8e00),(128,'complete',0xee00)]:
        at=0x70000+vector*8
        code+=f'lea eax,[{label}];mov word ptr [{at}],ax;shr eax,16;mov word ptr [{at+6}],ax;mov word ptr [{at+2}],8;mov word ptr [{at+4}],{attr};'
    code+='lidt [0x71000];mov ax,43;mov ds,ax;mov es,ax;'
    specs=[]
    families=[('flat32',0x8080,0xfffff,0xf2,0xc0,False,0),
        ('expand_down_valid',0x9000,0x8000,0xf6,0x40,False,0),
        ('expand_down_allocation_limit',0x8080,0x8000,0xf6,0x40,True,None),
        ('expand_down_first_push_limit',0x8002,0x8000,0xf6,0x40,True,0)]
    for family,sp,limit,access,flags,fault,offset in families:
        for version,prefix in enumerate([old,new]):
            index=len(specs);rec=0x81000+index*256;at=0x14000+version*0x200
            expected_pc=at+(9 if version==0 else 0)if family=='expand_down_allocation_limit'else at if fault else None
            descriptor=desc(0x600000,limit,access,flags);lo,hi=struct.unpack('<2I',descriptor)
            spec=dict(id=index,family=family,version=version,entry_SP=sp,entry_PC=at,record=rec,prefix_bytes=prefix.hex(),
                expected_faults=int(fault),expected_first_fault_PC=expected_pc,expected_complete_PC=at+len(prefix)+2,
                expected_final_ESP=(sp-176)&0xffffffff,expected_final_EBP=(sp-4)&0xffffffff,
                original_SUB_flags_not_required_equal_to_ENTER_preserved_flags=True,descriptor=descriptor.hex())
            specs.append(spec)
            code+=f'''mov esp,0x9f000;mov edi,{rec};xor eax,eax;mov ecx,64;rep stosd;
            mov dword ptr [{rec}],{index};mov dword ptr [{rec+4}],{version};mov dword ptr [{rec+8}],{len(specs)//2};
            mov dword ptr [0x80040],{rec};lea eax,[after{index}];mov [0x80048],eax;
            mov dword ptr [0x1e020],{lo};mov dword ptr [0x1e024],{hi};
            mov eax,0xa5a5a5a5;mov edi,0x607000;mov ecx,3072;rep stosd;
            mov eax,0xa55aa55a;mov ecx,0x11223344;mov edx,0x55667788;mov ebx,0x2468ace0;mov ebp,0x13579bdf;mov esi,0x31415926;mov edi,0x27182818;
            push 35;push {sp};push 0x893;push 27;push {at};iretd;
            after{index}:inc dword ptr [0x80004];
            '''
    code+='''mov dword ptr [0x80000],0x58e8d00d;done:hlt;jmp done;
    fault12:pushad;mov dword ptr [0x80044],12;jmp fault_common;
    fault13:pushad;mov dword ptr [0x80044],13;jmp fault_common;
    fault14:pushad;mov dword ptr [0x80044],14;
    fault_common:mov edi,[0x80040];inc dword ptr [edi+12];mov eax,[0x80044];mov [edi+16],eax;
    mov eax,[esp+36];mov [edi+20],eax;mov eax,[esp+32];mov [edi+24],eax;
    mov eax,[esp+48];mov [edi+28],eax;mov eax,[esp+8];mov [edi+32],eax;mov eax,[esp+44];mov [edi+36],eax;
    mov eax,[esp+28];mov [edi+40],eax;
    mov eax,[esp+28];mov [edi+128],eax;mov eax,[esp+24];mov [edi+132],eax;mov eax,[esp+20];mov [edi+136],eax;mov eax,[esp+16];mov [edi+140],eax;
    mov eax,[esp+48];mov [edi+144],eax;mov eax,[esp+8];mov [edi+148],eax;mov eax,[esp+4];mov [edi+152],eax;mov eax,[esp];mov [edi+156],eax;
    mov eax,[esp+40];mov [edi+160],eax;mov eax,[esp+52];mov [edi+164],eax;
    cmp dword ptr [0x80044],12;jne bad;cmp dword ptr [edi+12],1;jne bad;
    mov word ptr [0x1e020],0;popad;add esp,4;iretd;
    bad:mov dword ptr [0x80000],0x58e8bad0;badloop:hlt;jmp badloop;
    complete:pushad;mov edi,[0x80040];
    mov eax,[esp+28];mov [edi+64],eax;mov eax,[esp+24];mov [edi+68],eax;mov eax,[esp+20];mov [edi+72],eax;mov eax,[esp+16];mov [edi+76],eax;
    mov eax,[esp+44];mov [edi+80],eax;mov eax,[esp+8];mov [edi+84],eax;mov eax,[esp+4];mov [edi+88],eax;mov eax,[esp];mov [edi+92],eax;
    mov eax,[esp+40];mov [edi+96],eax;mov eax,[esp+36];mov [edi+100],eax;mov eax,[esp+48];mov [edi+104],eax;
    mov eax,[esp+8];add eax,0x600000;mov eax,[eax];mov [edi+108],eax;
    mov edx,[esp+44];add edx,0x600000;mov eax,[edx];mov [edi+112],eax;mov eax,[edx+4];mov [edi+116],eax;mov eax,[edx+8];mov [edi+120],eax;
    mov eax,[esp+32];mov [edi+124],eax;
    mov esp,0x9f000;jmp dword ptr [0x80048];
    '''
    raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000);payload[:len(raw)]=raw
    for version,prefix in enumerate([old,new]):
        at=0x14000+version*0x200;probe=prefix+bytes.fromhex('cd80f4ebfd');payload[at-0x10000:at-0x10000+len(probe)]=probe
    payload.extend(gdt)
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x1fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',len(gdt)-1,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/BANK/'template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom))
    put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/BANK/'source.asm',code.encode());put(OUT/BANK/'payload.bin',bytes(payload))
    emit(BANK+'/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),cases=specs,
        ROM_sha256=sha(bios),entry_flags=0x893,flat_data_selector43=True,user_CS=27,user_SS=35,kernel_SS=16,
        separate_ring0_exception_stack=True,TSS_selector48=True,IRQ_disabled_PIC_masked=True,
        primary_sources=['https://www.scs.stanford.edu/05au-cs240c/lab/i386/ENTER.htm','https://www.scs.stanford.edu/05au-cs240c/lab/i386/s09_08.htm'],
        oracle='386 ENTER must raiseSS0 if indicated local-variable allocation leaves expand-down stack; fault restarts its own instruction. Original SUB does not check bounds; next PUSH can fault instead.',
        new_obligation_not_accepted_PIT_or_normal_byte_bank_replay=True,
        primitive_only_not_actual_NT4_handler_or_full_ENTER20=True,
        flat_successful_v57_measured_domain_not_invalidated_solely_by_offdomain_model_failure=True,
        no_system_patch_or_admission=True))
    print('New ENTER primitive SS/restart bank built:8cases,own CPL3 probes and CPL0repair handler; not NT4 recovery or PIT.',flush=True)


def run(name):
    assert resumption_verified()and experiment_window_open();folder=OUT/BANK/name;assert not folder.exists()
    from vm_preflight_v57 import require_idle
    require_idle('v58-ENTER-semantics')
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        budget(50_000_000);vm=folder/'vm';shutil.copytree(OUT/BANK/'template',vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        exe=PARENT/'context-domain-observer-r1/86Box.exe';assert sha(exe)==read(PARENT/'context-domain-observer-build.json')['exe_sha256']
        import RF_matrix_v45 as runtime
        launch=runtime.setup(exe,folder,vm);plan=read(OUT/BANK/'predeclared.json')
        def summary(data):return dict(marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records_completed=struct.unpack_from('<I',data,0x80004)[0],
            reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),rows=[list(struct.unpack_from('<64I',data,c['record']))for c in plan['cases']],processes=[],bugcheck=['0x0'])
        sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('v58-ENTER-semantics-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,
                stop_when=lambda r:r['marker']in ['0x58e8d00d','0x58e8bad0'],cpu_label='v58-ENTER-SS-restart')
        result=read(folder/'reports/rom/result.json')
        emit(BANK+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),plan_sha256=sha(OUT/BANK/'predeclared.json'),
            result_sha256=sha(folder/'reports/rom/result.json'),complete=result['marker']=='0x58e8d00d',CPU=result['effective_cpu_model'],no_NT4_disks_used=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('ENTER primitive cohort closed:',result['marker'],result['records_completed'],flush=True)


if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
