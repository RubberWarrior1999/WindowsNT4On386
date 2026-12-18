"""Owned nonempty task-gate consumer and CPL0 prefix resumption calibration.

Software INT2 through a task gate: not an NMI-pin or actual NT4 HAL certificate.
"""
from v58_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import shutil,contextlib

BANK='taskgate-prefix'

def descriptor(base,access):return struct.pack('<HHBBBB',0x67,base&65535,(base>>16)&255,access,0,(base>>24)&255)

def build():
    assert not(OUT/BANK/'predeclared.json').exists();budget(10_000_000)
    paths=[ROOT/'performance-v56/context-LEA/resident-helper-original.bin',PARENT/'context-zero23/candidate-helper.bin',PARENT/'context-enter20/candidate-helper.bin']
    md=Cs(CS_ARCH_X86,CS_MODE_32);units=[]
    for version,path in enumerate(paths):
        unit=path.read_bytes()[:125]+bytes.fromhex('5f5e5b89ec5dc21000');rep=next(i for i in md.disasm(unit,0)if i.mnemonic=='rep stosd');cut=rep.address+rep.size
        patched=unit[:cut]+bytes.fromhex('cd02')+unit[cut:];assert len(patched)==136
        units.append(dict(version=version,name=['original','zero23','ENTER20'][version],unit=unit.hex(),with_INT2=patched.hex(),cut=cut,entry=0x14000+version*0x200))
    code='''cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x58a10001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    xor eax,eax;mov edi,0x70000;mov ecx,4096;rep stosd;mov edi,0x72000;mov ecx,128;rep stosd;
    mov dword ptr [0x70010],0x00580000;mov dword ptr [0x70014],0x00008500;
    mov word ptr [0x71000],23;mov dword ptr [0x71002],0x70000;lidt [0x71000];
    xor eax,eax;mov cr3,eax;mov word ptr [0x72066],104;mov ax,40;ltr ax;
    '''
    cases=[];sp=0x300800;source=sp+20
    for liveIF in [0,1]:
        for seed in [0,1,0x7fffffff,0xffffffff]:
            for unit in units:
                index=len(cases);rec=0x81000+index*512;version=unit['version'];at=unit['entry']
                cases.append(dict(id=index,version=version,seed=seed,entry_SP=sp,source=source,record=rec,entry_flags=2|(liveIF<<9),expected_saved_EIP=at+unit['cut']+2))
                code+=f'''mov esp,0x9f000;mov edi,{rec};xor eax,eax;mov ecx,128;rep stosd;
                mov dword ptr [{rec}],{index};mov dword ptr [{rec+4}],{version};mov dword ptr [{rec+8}],{seed};
                mov dword ptr [0x80040],{rec};mov dword ptr [0x80050],{source};
                mov byte ptr [0x1e05d],0x89;mov edi,0x73000;xor eax,eax;mov ecx,26;rep stosd;
                lea eax,[task_entry];mov [0x73020],eax;mov dword ptr [0x73024],2;
                '''
                for reg,value in enumerate([0xaa000000,0xaa000001,0xaa000002,0xaa000003,0x9d000,0xaa000005,0xaa000006,0xaa000007]):
                    code+=f'mov dword ptr [{0x73028+reg*4}],{value};'
                for off,sel in [(0x48,16),(0x4c,8),(0x50,16),(0x54,16),(0x58,16),(0x5c,16),(0x60,0)]:code+=f'mov dword ptr [{0x73000+off}],{sel};'
                code+=f'''mov word ptr [0x73066],104;
                mov eax,0xa5a5a5a5;mov edi,0x300000;mov ecx,1024;rep stosd;
                lea eax,[after{index}];mov [{sp}],eax;mov dword ptr [{sp+4}],0x400000;mov dword ptr [{sp+8}],{source};mov dword ptr [{sp+12}],0x12345678;mov dword ptr [{sp+16}],4;
                mov eax,{seed};mov edi,{source};mov ecx,8;rep stosd;mov dword ptr [{source+32}],0x202;
                push {2|(liveIF<<9)};popfd;
                mov eax,{seed};mov ecx,0x11223344;mov edx,0x55667788;mov ebx,0x2468ace0;mov ebp,0x13579bdf;mov esi,0x31415926;mov edi,0x27182818;mov esp,{sp};jmp {at};
                after{index}:pushfd;pushad;mov edi,{rec};
                '''
                for dest,off in enumerate([28,24,20,16,12,8,4,0]):
                    code+=f'mov eax,[esp+{off}];'
                    if dest==4:code+='add eax,4;'
                    code+=f'mov [edi+{32+dest*4}],eax;'
                code+='''mov eax,[esp+32];mov [edi+64],eax;xor eax,eax;str ax;mov [edi+68],eax;
                movzx eax,byte ptr [0x1e05d];mov [edi+20],eax;movzx eax,byte ptr [0x1e02d];mov [edi+24],eax;
                '''
                code+=f'lea edi,[edi+160];mov esi,{source-168};mov ecx,32;cld;rep movsd dword ptr es:[edi],dword ptr [esi];mov edi,{rec+288};mov esi,{source};mov ecx,9;rep movsd dword ptr es:[edi],dword ptr [esi];'
                code+='add esp,36;mov esp,0x9f000;inc dword ptr [0x80004];'
    code+='mov dword ptr [0x80000],0x58a1d00d;done:hlt;jmp done;task_entry:pushad;mov edi,[0x80040];pushfd;pop eax;mov [edi+156],eax;'
    for dest,off in enumerate([28,24,20,16,12,8,4,0]):code+=f'mov eax,[esp+{off}];mov [edi+{480+dest*4}],eax;'
    code+='''inc dword ptr [edi+12];xor eax,eax;str ax;mov [edi+136],eax;
    movzx eax,word ptr [0x73000];mov [edi+140],eax;mov eax,[0x72020];mov [edi+128],eax;mov eax,[0x72024];mov [edi+132],eax;
    movzx eax,byte ptr [0x1e05d];mov [edi+28],eax;
    lea edi,[edi+96];mov esi,0x72028;mov ecx,8;cld;rep movsd dword ptr es:[edi],dword ptr [esi];
    mov edi,[0x80040];add edi,352;mov esi,[0x80050];sub esi,168;mov ecx,32;rep movsd dword ptr es:[edi],dword ptr [esi];
    popad;iretd;'''
    raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000);payload[:len(raw)]=raw
    for u in units:payload[u['entry']-0x10000:u['entry']-0x10000+136]=bytes.fromhex(u['with_INT2'])
    gdt=bytearray(96);gdt[8:24]=bytes.fromhex('ffff0000009acf00ffff00000092cf00');gdt[40:48]=descriptor(0x72000,0x89);gdt[88:96]=descriptor(0x73000,0x89);payload.extend(gdt)
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x1fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',len(gdt)-1,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/BANK/'template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom));put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/BANK/'source.asm',code.encode());put(OUT/BANK/'payload.bin',bytes(payload))
    emit(BANK+'/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),ROM_sha256=sha(bios),units=units,cases=cases,
        expected_cases=24,current_TR=0x28,incoming_TR=0x58,outgoing_TSS=0x72000,incoming_TSS=0x73000,incoming_stack=0x9d000,
        handler_records_actual_loaded_GPRs_outgoing_TSS_and_private_context_then_task_returns=True,
        IRQ_IF0_IF1_tested_PIC_masked=True,distinct_private_stacks_TSS_and_context=True,
        no_TSS_or_transient_context_bytes_blindly_added_to_representation_R=True,
        event='Software INT2 through a DPL0 task gate after REP, then nonempty diagnostic consumer and IRETD/NT task return.',
        not_NMI_pin_delivery_priority_blocking_nesting_or_actual_NT4_HAL_KD_certificate=True,
        code_scope='Own CPL0 initialization prefixes and common9B return epilogue; one inserted INT2 after REP; not full kernel helper.',
        raw_diagnostic_values_may_differ_while_each_version_resumes_correctly=True,no_PIT_or_admission=True))
    print('CPL0 task-gate prefix calibration prepared24cases,3versions,IF0/1; nonempty TSS/frame consumer; not actual NT4 NMI',flush=True)

def run(name):
    from vm_preflight_v58 import require_idle
    assert resumption_verified()and experiment_window_open();folder=OUT/BANK/name;assert not folder.exists();require_idle('taskgate-prefix')
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        budget(50_000_000);vm=folder/'vm';shutil.copytree(OUT/BANK/'template',vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        exe=PARENT/'context-domain-observer-r1/86Box.exe';assert sha(exe)==read(PARENT/'context-domain-observer-build.json')['exe_sha256']
        import RF_matrix_v45 as runtime
        launch=runtime.setup(exe,folder,vm);plan=read(OUT/BANK/'predeclared.json')
        def summary(data):return dict(marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records_completed=struct.unpack_from('<I',data,0x80004)[0],
            reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),rows=[list(struct.unpack_from('<128I',data,c['record']))for c in plan['cases']],processes=[],bugcheck=['0x0'])
        sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('taskgate-prefix-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x58a1d00d',cpu_label='v58-taskgate-prefix')
        result=read(folder/'reports/rom/result.json');emit(BANK+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),complete=result['marker']=='0x58a1d00d',
            result_sha256=sha(folder/'reports/rom/result.json'),CPU=result['effective_cpu_model'],no_NT4_disks_or_kernel_candidate=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('CPL0 task-gate calibration closed',result['marker'],result['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
