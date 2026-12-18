"""Known synthetic CPL0 NT4-shaped identity fixtures, not real NT4 objects."""
from v58_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

BANK='MDL-owner/native-qualification'

def build():
    assert not(OUT/BANK/'predeclared.json').exists();budget(8_000_000)
    code='''cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x58d10001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    xor eax,eax;mov edi,0x30000;mov ecx,5120;rep stosd;
    mov edi,0x31000;mov eax,3;mov ecx,1024;pt0:stosd;add eax,4096;loop pt0;
    mov edi,0x34000;mov eax,0x400003;mov ecx,1024;pt1:stosd;add eax,4096;loop pt1;
    mov dword ptr [0x30000],0x31003;mov dword ptr [0x30004],0x34003;
    mov dword ptr [0x30800],0x33003;mov dword ptr [0x30ffc],0x32003;
    mov eax,0x30000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;
    '''
    reasons=[0,3,4,5,6,7,9,10,11,14,15,17,26,27,117,108,110];cases=[]
    for index,reason in enumerate(reasons):
        code+='''mov dword ptr [0x327fc],0x600003;mov dword ptr [0x33040],0x610003;mov dword ptr [0x33080],0x620003;
        mov dword ptr [0x600124],0x80010000;mov dword ptr [0x610000],6;mov dword ptr [0x610044],0x80020000;
        mov dword ptr [0x620000],3;mov dword ptr [0x6101e0],2;mov dword ptr [0x6101e4],4;mov dword ptr [0x620094],2;
        mov dword ptr [0x620080],100;mov dword ptr [0x620084],0;mov dword ptr [0x6101b0],200;mov dword ptr [0x6101b4],0;
        mov dword ptr [0x330c0],0x630003;mov dword ptr [0x61022c],0x80020000;
        mov dword ptr [0x630000],3;mov dword ptr [0x630094],2;mov dword ptr [0x630080],100;mov dword ptr [0x630084],0;
        '''
        if reason==3:code+='mov eax,cr0;and eax,0x7fffffff;mov cr0,eax;'
        elif reason==4:code+='mov dword ptr [0x327fc],0;'
        elif reason==5:code+='mov dword ptr [0x600124],0x1234;'
        elif reason==6:code+='mov dword ptr [0x33040],0;'
        elif reason==7:code+='mov dword ptr [0x610000],5;'
        elif reason==9:code+='mov dword ptr [0x610044],0x1234;'
        elif reason==10:code+='mov dword ptr [0x33080],0;'
        elif reason==11:code+='mov dword ptr [0x620000],2;'
        elif reason==14:code+='mov dword ptr [0x6101e0],0;'
        elif reason==15:code+='mov dword ptr [0x6101e4],0;'
        elif reason==17:code+='mov dword ptr [0x620094],3;'
        elif reason==26:code+='mov dword ptr [0x620080],0;'
        elif reason==27:code+='mov dword ptr [0x6101b0],50;'
        elif reason==117:code+='mov dword ptr [0x620094],8;mov dword ptr [0x620080],300;mov dword ptr [0x61022c],0x80030000;'
        elif reason==108:code+='mov dword ptr [0x61022c],0x1234;'
        elif reason==110:code+='mov dword ptr [0x61022c],0x80030000;mov dword ptr [0x630094],3;'
        reported_reason=17 if reason==117 else 0 if reason in [108,110]else reason
        code+=f'mov eax,cr3;mov cr3,eax;mov ebx,{index};mov eax,{reported_reason};call 0x14000;inc dword ptr [0x80004];'
        if reason==3:code+='mov eax,cr0;or eax,0x80000000;mov cr0,eax;'
        owner_status=int(reason in [0,117])
        owner_reason={0:0,3:1,4:2,5:3,6:3,7:3,9:4,10:4,11:4,14:6,15:6,17:10,26:12,27:12,117:0,108:8,110:10}[reason]
        cases.append(dict(id=index,case_kind=reason,expected_reason=reported_reason,qualified_status=int(reported_reason==0),
            owner_expected_status=owner_status,owner_expected_reason=owner_reason,
            expected_legacy_relation=1 if reason==0 else 0 if reason in [108,110]else 2))
    code+='mov dword ptr [0x80000],0x58d1d00d;done:hlt;jmp done;'
    raw=assemble(code,0x10000);assert len(raw)<0x4000;payload=bytearray(0xe000);payload[:len(raw)]=raw;payload[0x4000:0x4002]=bytes.fromhex('90c3')
    gdt=bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00');payload.extend(gdt)
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x1fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',len(gdt)-1,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/BANK/'template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom))
    put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/BANK/'source.asm',code.encode());put(OUT/BANK/'targets.txt',b'14000 1 5 0 32 90\n')
    emit(BANK+'/predeclared.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),ROM_sha256=sha(bios),cases=cases,
        target_PC=0x14000,known_synthetic_CPL0_layout_not_actual_NT4_objects=True,
        paging_on_except_reason3=True,physical_RAM_reads_do_not_set_AD=True,
        CPL3_TEB_gates_covered_by_host_fixture_not_this_native_fixture=True,
        all27failure_reasons_not_claimed_natively=True,no_NT4_disks_or_system_patch=True))
    print('Owner native fixture prepared17known CPL0 cases,including valid APC attachment and invalid owner controls',flush=True)

def run(kind,name):
    from vm_preflight_v58 import require_idle
    assert kind in ['gates','twin']and resumption_verified()and experiment_window_open()
    folder=OUT/'MDL-owner/calibration'/kind/name;assert not folder.exists();require_idle('identity-'+kind)
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        budget(50_000_000);template=OUT/BANK/'template'if kind=='gates'else PARENT/'context-zero23-PIT/qualification/template'
        vm=folder/'vm';shutil.copytree(template,vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        os.environ['NT4_V49_TRACE']=str(folder/'events.jsonl')
        os.environ['NT4_V49_TARGETS']=str(OUT/BANK/'targets.txt'if kind=='gates'else PARENT/'context-zero23-PIT/qualification/boundaries.txt')
        import RF_matrix_v45 as runtime
        exe=OUT/'MDL-owner/observer-r1/86Box.exe';assert sha(exe)==read(OUT/'MDL-owner/observer-build.json')['exe_sha256'];launch=runtime.setup(exe,folder,vm)
        def summary(data):
            marker,count=struct.unpack_from('<2I',data,0x80000)
            return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),processes=[],bugcheck=['0x0'],
                fixture_header=list(struct.unpack_from('<6I',data,0x80068)),rows=[list(struct.unpack_from('<16I',data,0x81000+n*64))for n in range(min(count,2))]if kind=='twin'else[])
        done='0x58d1d00d'if kind=='gates'else'0x57f1d00d';sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('identity-'+kind+'-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']==done,cpu_label='v58-identity-'+kind)
        r=read(folder/'reports/rom/result.json')
        emit('MDL-owner/calibration/'+kind+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),complete=r['marker']==done,CPU=r['effective_cpu_model'],
            result_sha256=sha(folder/'reports/rom/result.json'),events_sha256=sha(folder/'events.jsonl'),no_NT4_disks=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('Identity calibration closed',kind,r['marker'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2],sys.argv[3])
