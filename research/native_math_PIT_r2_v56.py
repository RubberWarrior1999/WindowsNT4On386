"""New PFN-word and FLAGS component hypotheses; no old timing campaign replay."""
from v56_common import *
from kernel_386_v14 import assemble
from keystone import Ks,KS_ARCH_X86,KS_MODE_16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import shutil,contextlib
PLAN=OUT/'native-math-PIT-r2/predeclared.json'

def build():
    assert not PLAN.exists();budget(8_000_000);rows=[]
    for case in range(2):
        for n in[1024,4096]:
            for pair in range(3):
                for order in range(2):
                    for group in range(8):
                        for part in range(4):
                            variant=(((part^(part>>1))&1)^order)if pair==0 else 0 if pair==1 else 1
                            seed=([0,0x80,0xffffffff,0x80000000]if case==0 else[0x9f007,0xa0007,0x100007,0x2000007])[group%4]
                            rows.append(dict(id=len(rows),case=case,n=n,pair=pair,order=order,group=group,part=part,variant=variant,seed=seed))
    assert len(rows)==768
    original=(OUT/'context-LEA/PIT-original.bin').read_bytes();word=(OUT/'context-LEA/PIT-compact.bin').read_bytes()
    code=f'''mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x9f000;cli;cld;
    mov [0x80038],edx;mov dword ptr [0x80000],0x56b40001;mov dword ptr [0x80004],0;
    mov al,0x34;out 0x43,al;xor al,al;out 0x40,al;out 0x40,al;
    mov dword ptr [0x80040],0x18000;
    row_begin:mov esi,[0x80040];mov eax,[esi];mov [0x80044],eax;mov edi,[esi+4];mov [0x80048],edi;
    shl eax,10;lea ebx,[eax+0x14000];cmp dword ptr [esi+8],0;je selected;add ebx,0x200;
    selected:mov ecx,[esi+12];xor edx,edx;mov edi,8;
    warm_loop:call invoke;dec edi;jnz warm_loop;
    xor edx,edx;mov dword ptr [0x80058],0;
    call clock;mov [0x8004c],eax;measure_begin:mov edi,dword ptr [0x80048];
    hot_loop:call invoke;add dword ptr [0x80058],eax;dec edi;jnz hot_loop;
    measure_end:call clock;mov [0x80050],eax;mov [0x80054],edx;mov edx,[0x8004c];sub edx,eax;and edx,65535;
    mov edi,[0x80004];shl edi,6;add edi,0x81000;mov [edi],edx;mov eax,[0x80048];mov [edi+4],eax;
    mov eax,[0x80044];mov [edi+8],eax;mov esi,[0x80040];mov eax,[esi+8];mov [edi+12],eax;
    mov eax,[0x80058];mov [edi+16],eax;mov eax,[0x80054];mov [edi+20],eax;mov [edi+24],ecx;
    mov eax,[0x8004c];mov [edi+32],eax;mov eax,[0x80050];mov [edi+36],eax;
    inc dword ptr [0x80004];add dword ptr [0x80040],16;cmp dword ptr [0x80004],{len(rows)};jb row_begin;
    mov dword ptr [0x80000],0x56b4d00d;done:hlt;jmp done;
    invoke:cmp dword ptr [0x80044],1;call ebx;ret;
    clock:xor eax,eax;out 0x43,al;in al,0x40;mov ah,al;in al,0x40;xchg al,ah;movzx eax,ax;ret;'''
    raw=assemble(code,0x10000);assert len(raw)<0x4000;payload=bytearray(0xe000)
    functions=[(0x14000,original),(0x14200,word),(0x14400,(OUT/'fast-PFN/PIT-original.bin').read_bytes()),(0x14600,(OUT/'fast-PFN/PIT-candidate.bin').read_bytes())]
    for at,data in[(0x10000,raw)]+functions+[(0x18000,b''.join(struct.pack('<4I',r['case'],r['n'],r['variant'],r['seed'])for r in rows))]:payload[at-0x10000:at-0x10000+len(data)]=data
    payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    bootasm=f'cli;cld;xor ax,ax;mov ss,ax;mov sp,0x9000;mov ax,0xf000;mov ds,ax;mov ax,0x1000;mov es,ax;mov si,0x1000;xor di,di;mov cx,{len(payload)};rep movsb;lgdt [0x800];mov eax,cr0;and eax,0x9fffffff;or eax,1;mov cr0,eax;'
    boot=bytes(Ks(KS_ARCH_X86,KS_MODE_16).asm(bootasm,0)[0])+bytes.fromhex('66ea000001000800')
    rom=bytearray(b'\xff'*65536);rom[:len(boot)]=boot;rom[0x800:0x806]=struct.pack('<HI',23,0x1e000);rom[0x1000:0x1000+len(payload)]=payload;rom[0xfff0:0xfff5]=bytes.fromhex('ea000000f0')
    vm=OUT/'native-math-PIT-r2/template';bios=vm/'roms/machines/asus386/ASUS_ISA-386C_BIOS.bin';put(bios,bytes(rom));put(vm/'86box.cfg',(ROOT/'performance-v50/observer-ROM-package-r1/templates/extended/am386-dx40/86box.cfg').read_bytes())
    ops=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(raw,0x10000));begin=next(i for i in ops if i.mnemonic=='mov'and i.op_str=='edi, dword ptr [0x80048]')
    hot=next(i for i in ops if i.address==begin.address+begin.size);assert hot.mnemonic=='call'
    end=next(ops[k+2]for k,i in enumerate(ops)if i.mnemonic=='dec'and i.op_str=='edi'and k+2<len(ops)and ops[k+1].mnemonic=='jne'and ops[k+1].op_str==hex(hot.address));assert end.mnemonic=='call'
    put(OUT/'native-math-PIT-r2/boundaries.txt',''.join(f'{i.address:x} {i.size} 5 0 32 {i.bytes.hex()}\n'for i in[begin,end]).encode())
    put(OUT/'native-math-PIT-r2/payload.bin',bytes(payload));put(OUT/'native-math-PIT-r2/source.asm',code.encode())
    emit('native-math-PIT-r2/predeclared.json',dict(rows=rows,expected_records=len(rows),case_names=['PrepareWrite context-base LEA reuse','Private fast CAS redundant PFN register mask'],
        functions=[dict(address=a,bytes=d.hex())for a,d in functions],ROM_sha256=sha(bios),payload_sha256=sha(OUT/'native-math-PIT-r2/payload.bin'),
        bootstrap_seed=5604096,bootstrap_draws=10000,frequency=1193182,lengths=[1024,4096],groups_per_order=8,orders=['ABBA','BAAB'],pairs=['A/B','A/A','B/B'],
        gate=dict(median_saving_over_cycles=1,lower_bootstrap95_over_cycles=1,positive_fraction_at_least=.9,AA_and_BB_absolute_p95_below_half_AB=True),
        clock_gate='Each model-boundary delta versus PIT within max250cycles or2pct; no full PIT turn allowed',
        scope='Am386DX40MHz interpreter, CPL0 flat ordinary RAM paging-off IRQ-disabled; inclusive common call/control/checksum costs; no OS speedup',
        actual_REP_postcondition_required=True,all_FLAGS_preserved_in_normal_window=True,
        stack_residual_and_debug_differences_not_admitted=True,no_system_candidate_admitted=True,
        original_v55_1152_samples_not_repeated=True,boundaries=[dict(pc=i.address,bytes=i.bytes.hex())for i in[begin,end]]))
    print('New FLAGS/PFN PIT bank prepared:',len(rows),'samples; predeclared precision and clock gates; no kernel substitution')

def run_locked(name):
    from vm_preflight_v56 import require_idle
    pending=read(OUT/'native-fault-frontiers386-r1-resource-wait.json');assert pending['state']not in['WAITING_RESOURCE','STARTING','RUNNING'],'Do not compete with queued native-fault job'
    require_idle('FLAGS-PIT');assert LOCK.read_text()==str(os.getpid())and experiment_window_open();budget(50_000_000)
    assert read(OUT/'native-math-PIT-r2/byte-qualification-link.json')['passed'];plan=read(PLAN);folder=OUT/'native-math-PIT-r2'/name;assert not folder.exists();vm=folder/'vm';shutil.copytree(OUT/'native-math-PIT-r2/template',vm);(folder/'reports').mkdir()
    for key in list(os.environ):
        if key.startswith('NT4_'):os.environ.pop(key)
    os.environ['NT4_V49_TARGETS']=str(OUT/'native-math-PIT-r2/boundaries.txt');os.environ['NT4_V49_TRACE']=str(folder/'boundaries.jsonl')
    import RF_matrix_v45 as runtime
    exe=ROOT/'performance-v50/observer-r1/86Box.exe';launch=runtime.setup(exe,folder,vm)
    def summary(data):
        marker,count=struct.unpack_from('<2I',data,0x80000)
        return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),processes=[],bugcheck=['0x0'],
            rows=[list(struct.unpack_from('<16I',data,0x81000+i*64))for i in range(min(count,plan['expected_records']))])
    sys.argv=[sys.argv[0],'rom','150']
    with(folder/'console.txt').open('x',encoding='utf-8')as log,contextlib.redirect_stdout(log):
        require_idle('Context-LEA-PIT-immediate-prelaunch');launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x56b4d00d',cpu_label='v56-Context-LEA-PIT')
    result=read(folder/'reports/rom/result.json')
    emit('native-math-PIT-r2/'+name+'-receipt.json',dict(result_sha256=sha(folder/'reports/rom/result.json'),plan_sha256=sha(PLAN),CPU=result['effective_cpu_model'],
        complete=result['marker']=='0x56b4d00d',records_completed=result['records_completed'],no_disks_or_OS_used=True,no_system_admission=True))
    print('FLAGS-PIT closed:',result['marker'],result['records_completed'],'records; partial results retained')


def run(name):
    state=read(OUT/'Try-assist386-r1-resource-wait.json')['state']
    assert state not in ['WAITING_RESOURCE','STARTING','RUNNING'],'Do not compete with the single queued Try job'
    assert datetime.now(timezone.utc)<datetime.fromisoformat(read(OUT/'session.json')['close_experiments_UTC'])-__import__('datetime').timedelta(minutes=5)
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:run_locked(name)
    finally:assert LOCK.read_text()==str(os.getpid());LOCK.unlink()

if __name__=='__main__':
    if sys.argv[1]=='build':build()
    elif sys.argv[1]=='run':run(sys.argv[2])
