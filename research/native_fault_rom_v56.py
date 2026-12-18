"""Diskless original NT4 fallback fault-frontier diagnostics, outside resident-API domain."""
from v56_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
import shutil,contextlib

CASES=[
 dict(name='SListPop-head-read',kind='pop',head=0x200000,node=0x220000,fault_offset=2,access='read'),
 dict(name='SListPop-node-read',kind='pop',head=0x210000,node=0x200000,fault_offset=8,access='read'),
 dict(name='SListPush-head-read',kind='push',head=0x200000,node=0x220000,fault_offset=2,access='read'),
 dict(name='SListPush-node-write',kind='push',head=0x210000,node=0x200000,fault_offset=4,access='write'),
 dict(name='Compare64-desired-read',kind='compare',target=0x230000,desired=0x200000,comparand=0x250000,fault_offset=4,access='read'),
 dict(name='Compare64-comparand-read',kind='compare',target=0x230000,desired=0x240000,comparand=0x200000,fault_offset=13,access='read'),
 dict(name='Compare64-target-read',kind='compare',target=0x200000,desired=0x240000,comparand=0x250000,fault_offset=20,access='read'),
 dict(name='AddLarge-target-read',kind='add',target=0x200000,fault_offset=11,access='read'),
 dict(name='Exfi386Increment-RMW',kind='inc',target=0x200000,fault_offset=0,access='RMW'),
 dict(name='Exfi386Decrement-RMW',kind='dec',target=0x200000,fault_offset=0,access='RMW')]
BODIES={'pop':(0x14000,0x3e368,18),'push':(0x14200,0x3e37c,14),'compare':(0x14400,0x3e3ec,50),
        'add':(0x14600,0x3e428,49),'inc':(0x14800,0x3e38c,10),'dec':(0x14a00,0x3e398,10)}

def build():
    assert not(OUT/'native-fault-ROM-plan.json').exists();budget(6_000_000)
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
    code='''cli;mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;cld;
    mov [0x80038],edx;mov dword ptr [0x80000],0x55f00001;mov dword ptr [0x80004],0;
    mov al,0xff;out 0x21,al;out 0xa1,al;
    mov word ptr [0x71000],119;mov dword ptr [0x71002],0x70000;
    lea eax,[pf_handler];mov word ptr [0x70070],ax;shr eax,16;mov word ptr [0x70076],ax;mov word ptr [0x70072],8;mov word ptr [0x70074],0x8e00;lidt [0x71000];
    mov edi,0x60000;xor eax,eax;mov ecx,1024;rep stosd;
    mov edi,0x61000;mov eax,3;mov ecx,1024;identity:stosd;add eax,4096;loop identity;
    mov dword ptr [0x60000],0x61003;mov dword ptr [0x61c00],0x200003;
    mov eax,0x60000;mov cr3,eax;mov eax,cr0;or eax,0x80000000;mov cr0,eax;'''
    records=[];names=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
    for n,c in enumerate(CASES):
        record=0x90000+n*128;at,source,size=BODIES[c['kind']];r=dict(c,id=n,record=record,body=at,original_RVA=source,
            fault_PC=at+c['fault_offset']);records.append(r)
        code+=f'mov esp,0x9f000;mov dword ptr [0x80040],{record};mov dword ptr [{record}],0;'
        kind=c['kind'];ecx=0x12345678;edx=0x260000;args=[]
        if kind in['pop','push']:
            head,node=c['head'],c['node'];initial=0x270000 if kind=='push'else node
            code+=f'mov dword ptr [{head}],{initial};mov dword ptr [{head+4}],2;mov dword ptr [{node}],0x270000;'
            ecx=head;edx=node if kind=='push'else 0x260000
            if kind=='push':args=[0x260000]
        elif kind=='compare':
            for address,value in[(c['target'],0x0123456789abcdef),(c['desired'],0x2233445566778899),(c['comparand'],0x0123456789abcdef)]:
                code+=f'mov dword ptr [{address}],{value&0xffffffff};mov dword ptr [{address+4}],{value>>32};'
            ecx=c['target'];edx=c['desired'];args=[0x260000,c['comparand']]
        elif kind=='add':
            code+='mov dword ptr [0x200000],0x89abcdef;mov dword ptr [0x200004],0x01234567;'
            args=[0x260000,1,1,c['target']]
        else:
            code+=f"mov dword ptr [0x200000],{0x7fffffff if kind=='inc'else 1};";ecx=c['target']
        code+='mov dword ptr [0x61800],0;mov eax,cr3;mov cr3,eax;'
        code+=f'mov eax,0x2468ace0;mov ecx,{ecx};mov edx,{edx};mov ebx,0x11223344;mov ebp,0x77889900;mov esi,0x33445566;mov edi,0x55667788;'
        for value in args:code+=f'push {value};'
        code+=f'push 0x202;popfd;call {at};'
        for i,reg in enumerate(names):code+=f'mov dword ptr [{record+64+i*4}],{reg};'
        code+=f'pushfd;pop dword ptr [{record+96}];cli;mov eax,[0x200000];mov [{record+100}],eax;mov eax,[0x200004];mov [{record+104}],eax;'
        if kind in['pop','push']:
            code+=f'mov eax,[{c["head"]}];mov [{record+108}],eax;mov eax,[{c["head"]+4}];mov [{record+112}],eax;mov eax,[{c["node"]}];mov [{record+116}],eax;'
        code+=f'mov dword ptr [{record+120}],{0x55f00000+n};inc dword ptr [0x80004];'
    code+='mov dword ptr [0x80000],0x55f0d00d;done:hlt;jmp done;'
    code+='''pf_handler:pushad;mov edi,[0x80040];inc dword ptr [edi];
    mov eax,[esp+36];mov [edi+4],eax;mov eax,[esp+32];mov [edi+8],eax;mov eax,cr2;mov [edi+12],eax;mov eax,[esp+44];mov [edi+16],eax;
    mov eax,[esp+28];mov [edi+20],eax;mov eax,[esp+24];mov [edi+24],eax;mov eax,[esp+20];mov [edi+28],eax;mov eax,[esp+16];mov [edi+32],eax;
    mov eax,[esp+12];add eax,16;mov [edi+36],eax;mov eax,[esp+8];mov [edi+40],eax;mov eax,[esp+4];mov [edi+44],eax;mov eax,[esp];mov [edi+48],eax;
    mov eax,[0x300000];mov [edi+52],eax;mov eax,[0x300004];mov [edi+56],eax;
    mov dword ptr [0x61800],0x200003;mov eax,cr3;mov cr3,eax;popad;add esp,4;iretd;'''
    raw=assemble(code,0x10000);assert len(raw)<0x4000
    payload=bytearray(0xe000);payload[:len(raw)]=raw
    for at,source,size in BODIES.values():payload[at-0x10000:at-0x10000+size]=image.get_data(source,size)
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',23,0x1e000)
    rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/'native-fault-ROM-template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom))
    put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    put(OUT/'native-fault-ROM.asm',code.encode());put(OUT/'native-fault-ROM-payload.bin',bytes(payload))
    emit('native-fault-ROM-plan.json',dict(cases=records,kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),
        bodies={k:dict(private_address=v[0],source_RVA=v[1],bytes=v[2])for k,v in BODIES.items()},ROM_sha256=sha(bios),
        domain='Owned synthetic buffers with a deliberately absent data page; outside original resident-memory kernel API contract',
        purpose='Identify raw CPU fault frontiers and retry, not certify original APIs for pageable data',
        no_NT4_disks_or_system_patch=True,one_page_repair_by_own_test_handler=True,
        PIC_masked_entry_IF_1=True,plain_read_error_expected=0,plain_write_error_expected=2,
        RMW_error_class_observed_separately_not_assumed_a_CPU_certificate=True,
        no_fault_record_or_unknown_can_grant_admission=True))
    print('Native fault ROM built:',len(records),'owned-buffer cases; original active fallback bytes; no Windows or disks',flush=True)

def run(name):
    from vm_preflight_v56 import require_idle
    assert read(OUT/'parent-resumption-verification.json')['full_stream_reconstruction_passed']; require_idle('native-fault-ROM');assert not LOCK.exists() and experiment_window_open();budget(8_000_000)
    folder=OUT/name;assert not folder.exists();vm=folder/'vm';shutil.copytree(OUT/'native-fault-ROM-template',vm);(folder/'reports').mkdir()
    for key in list(os.environ):
        if key.startswith('NT4_'):os.environ.pop(key)
    import RF_matrix_v45 as runtime
    exe=ROOT/'performance-v50/observer-r1/86Box.exe';launch=runtime.setup(exe,folder,vm)
    plan=read(OUT/'native-fault-ROM-plan.json')
    def summary(data):
        return dict(marker=hex(struct.unpack_from('<I',data,0x80000)[0]),records_completed=struct.unpack_from('<I',data,0x80004)[0],
            reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),processes=[],bugcheck=['0x0'],
            rows=[list(struct.unpack_from('<32I',data,c['record']))for c in plan['cases']])
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    try:
        sys.argv=[sys.argv[0],'rom','120']
        with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
            require_idle('native-fault-immediate-prelaunch')
            launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x55f0d00d',cpu_label='v56-native-fault-ROM')
    finally:LOCK.unlink()
    result=read(folder/'reports/rom/result.json')
    emit(name+'-run-receipt.json',dict(result_sha256=sha(folder/'reports/rom/result.json'),plan_sha256=sha(OUT/'native-fault-ROM-plan.json'),
        completed=result['marker']=='0x55f0d00d',records_completed=result['records_completed'],CPU=result['effective_cpu_model'],
        NT4_disks_used=False,candidate_admitted=False))
    print('Native fault ROM closed:',name,result['marker'],result['records_completed'],'completed cases; partial records retained if incomplete',flush=True)

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
