"""New observer qualification: distinct caches and same-payload neutrality twin."""
from v57_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

def build():
    where='context-domain-calibration/nonflat';assert not(OUT/where/'predeclared.json').exists();budget(6_000_000)
    code='''cli;cld;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;
    mov [0x80038],edx;mov dword ptr [0x80000],0x57c10001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    mov dword ptr [0x600800],0x15000;mov dword ptr [0x600804],0x40000;mov dword ptr [0x600808],0x814;
    mov dword ptr [0x60080c],0xdead00;mov dword ptr [0x600810],4;
    mov edi,0x200814;mov eax,0x11110000;mov ecx,8;fill:stosd;inc eax;loop fill;mov dword ptr [0x200834],0x202;
    xor eax,eax;mov edi,0x72000;mov ecx,26;rep stosd;mov ax,48;ltr ax;mov word ptr [0x1e032],0x3000;mov word ptr [0x1e030],0x7f;mov ax,24;mov ds,ax;mov ax,32;mov es,ax;mov ax,40;mov ss,ax;mov esp,0x800;mov ebp,0x814;push 2;popfd;jmp 0x14000;
    '''
    probe=assemble('push ebp;mov ebp,esp;sub esp,0xa0;push ebx;mov ax,16;mov ss,ax;mov ds,ax;mov es,ax;mov esp,0x9f000;mov dword ptr [0x80004],1;mov dword ptr [0x80000],0x57c1d00d;done:hlt;jmp done;',0x14000)
    assert probe[:10].hex()=='5589e581eca000000053';raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000);payload[:len(raw)]=raw;payload[0x4000:0x4000+len(probe)]=probe
    gdt=bytearray(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    for base,limit in [(0x200000,0x1fff),(0x400000,0x2fff),(0x600000,0x3fff)]:gdt.extend(struct.pack('<HHBBBB',limit&65535,base&65535,(base>>16)&255,0x92,0x40|((limit>>16)&15),(base>>24)&255))
    gdt.extend(struct.pack('<HHBBBB',0x67,0x2000,7,0x89,0,0));payload.extend(gdt)
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800');rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',len(gdt)-1,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/where/'template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom));put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/where/'source.asm',(code+'\n; probe bytes\n'+probe.hex()).encode());emit(where+'/predeclared.json',dict(time_UTC=utcnow(),ROM_sha256=sha(bios),probe_PC=0x14000,
        expected_segment_order=['SS','DS','ES'],expected_selectors=[40,24,32],expected_bases=[0x600000,0x200000,0x400000],expected_limits=[0x3fff,0x1fff,0x2fff],
        expected_single_entry=True,expected_args=[0x15000,0x40000,0x814,0xdead00,4],expected_context=[0x11110000+i for i in range(8)]+[0x202],
        only_synthetic_owned_shape_not_NT4_or_full_helper_execution=True,no_old_accepted_campaign_replay=True))
    emit('context-domain-calibration/plan.json',dict(time_UTC=utcnow(),observer_build_sha256=sha(OUT/'context-domain-observer-build.json'),
        qualification_jobs=['Nonflat distinct SS/DS/ES bases and limits with known stack/context values','Identical existing zero23 qualification ROM under new observer; compare architectural records and model-boundary deltas to sealed old observer results'],
        no_replay_of_384sample_PIT_campaign=True,old_reference_result_reused_not_rerun=True,
        Windows_use_requires_both_qualification_jobs_pass=True,no_CPU_global_architecture_certificate=True))
    print('Context observer new nonflat calibration ROM built; existing2row ROM reserved for new observer twin, no old timing campaign replay',flush=True)

def run(kind,name):
    from vm_preflight_v57 import require_idle
    assert kind in ['nonflat','twin']and experiment_window_open();folder=OUT/'context-domain-calibration'/kind/name;assert not folder.exists()
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:
        require_idle('context-calibration-'+kind);budget(50_000_000)
        template=OUT/('context-domain-calibration/nonflat/template'if kind=='nonflat'else'context-zero23-PIT/qualification/template');vm=folder/'vm';shutil.copytree(template,vm);(folder/'reports').mkdir()
        for key in list(os.environ):
            if key.startswith('NT4_'):os.environ.pop(key)
        os.environ['NT4_V57_CONTEXT_TRACE']=str(folder/'contexts.json');os.environ['NT4_V57_CONTEXT_FLUSH']='1';os.environ['NT4_V57_CONTEXT_PC']='14000'if kind=='nonflat'else'801f2c40'
        if kind=='twin':os.environ['NT4_V49_TARGETS']=str(OUT/'context-zero23-PIT/qualification/boundaries.txt');os.environ['NT4_V49_TRACE']=str(folder/'boundaries.jsonl')
        import RF_matrix_v45 as runtime
        exe=OUT/'context-domain-observer-r1/86Box.exe';assert sha(exe)==read(OUT/'context-domain-observer-build.json')['exe_sha256'];launch=runtime.setup(exe,folder,vm)
        def summary(data):
            marker,count=struct.unpack_from('<2I',data,0x80000)
            return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),processes=[],bugcheck=['0x0'],
                fixture_header=list(struct.unpack_from('<6I',data,0x80068)),rows=[list(struct.unpack_from('<16I',data,0x81000+n*64))for n in range(min(count,2))]if kind=='twin'else[])
        sys.argv=[sys.argv[0],'rom','120'];done='0x57c1d00d'if kind=='nonflat'else'0x57f1d00d'
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('context-calibration-'+kind+'-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']==done,cpu_label='v57-context-'+kind)
        result=read(folder/'reports/rom/result.json');emit('context-domain-calibration/'+kind+'/'+name+'-receipt.json',dict(time_UTC=utcnow(),source_result_sha256=sha(folder/'reports/rom/result.json'),
            CPU=result['effective_cpu_model'],complete=result['marker']==done,no_NT4_disks_used=True,new_observer_not_assumed_qualified=True))
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
    print('New context observer calibration closed',kind,result['marker'],result['records_completed'],flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2],sys.argv[3])
