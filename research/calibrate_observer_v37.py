"""Independent read/copy positive and negative controls in a private ROM."""
from superopt_v37 import OUT,ROOT,atomic_json,core,instructions
import profile_superopt_v34 as p,boolean_bench_v24 as b
import os,shutil,struct,json,sys
LAB=OUT/'observer-calibration'

def main():
    assert not LAB.exists(),'Use separate evidence for a new calibration attempt'
    LAB.mkdir();b.BENCH=LAB/'rom';b.PROFILES=[b.PROFILES[0]];b.CASES=[];b.build();vm=b.BENCH/'am386-dx40'
    shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms/video',vm/'roms/video')
    prefix='mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;'
    code=prefix+'''mov dword ptr [0x30000],0x434241c3;mov dword ptr [0x30004],0x47464544;mov dword ptr [0x30008],0x4b4a4948;
    mov eax,[0x30000];lea eax,[0x30000];mov eax,0x30000;call eax;
    mov esi,0x30000;mov edi,0x31000;mov ecx,11;rep movsb;
    mov esi,0x30000;mov edi,0x32000;xor ecx,ecx;rep movsb;
    mov esi,0x30003;mov edi,0x31013;mov ecx,4;std;rep movsb;cld;
    mov ecx,7;mov edi,5;cmp ecx,edi;
    mov ecx,3000000;flushloop:nop;dec ecx;jnz flushloop;
    mov dword ptr [0x80000],0x37c0d00d;stop:hlt;jmp stop;'''
    payload=bytearray(core.assemble(code,0x10000));body=bytes(payload);decoded=instructions(body);reads=[];negative=[];specs=[]
    for i in decoded:
        pc=0x10000+i.address;raw=bytes(i.bytes).hex()
        if raw=='a100000300':specs.append(f'{pc:x} -1 -1 1 30000 3 4 0 1 0 {raw}');reads.append(pc)
        elif raw=='f3a4':specs.append(f'{pc:x} 6 -1 1 0 3 1 0 2 1 {raw}');reads.append(pc)
        elif i.mnemonic=='cmp':specs.append(f'{pc:x} -1 -1 1 0 3 0 0 3 0 {raw}');gate=pc
        elif i.mnemonic in ['lea','call']:negative.append(pc)
    assert len(reads)==4
    payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'))
    file=next((vm/'roms/machines/asus386').glob('*.bin'));rom=bytearray(file.read_bytes());rom[0x1000:0x1000+len(payload)]=payload;file.write_bytes(rom)
    (LAB/'sites.txt').write_text('\n'.join(specs)+'\n');(LAB/'ranges.txt').write_text('30000 30020\n')
    target=next(i for i in decoded if i.mnemonic=='nop');cfg=p.config(LAB/'retire.txt',[dict(pc=0x10000+target.address,expected=bytes(target.bytes).hex())])
    os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_OBSERVER37_CFG']=str(LAB/'sites.txt');os.environ['NT4_OBSERVER37_RANGES']=str(LAB/'ranges.txt');os.environ.pop('NT4_OBSERVER37_COOKIE',None)
    p.RUNTIME=LAB/'runtime';exe=OUT/'observer/86Box.exe';launch=p.setup(vm,exe);sys.argv=[sys.argv[0],'v37-observer-controls','120']
    def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]),forward=data[0x31000:0x3100b].hex(),reverse=data[0x31010:0x31014].hex(),zero=data[0x32000:0x32004].hex())
    launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']=='0x37c0d00d',cpu_label='am386-dx40-observer-calibration')
    report=json.loads((p.RUNTIME/'reports/v37-observer-controls/result.json').read_text());assert report['marker']=='0x37c0d00d' and report['invisible'] and report['private_desktop_never_activated']
    assert report['forward']=='c34142434445464748494a' and report['reverse']=='c3414243' and report['zero']=='00000000'
    rows=[]
    for file in LAB.glob('sites.txt.obs.*.jsonl'):
        complete=[json.loads(line) for line in file.read_text().splitlines()];rows.append(next(r for r in reversed(complete) if r['epoch']==r['end_epoch']))
    assert len(rows)==1;r=rows[0];assert not any(r[k] for k in ['mismatch','unreadable','overflow','unresolved_wrap'])
    events=r['events'];actual=[(e[0],e[2],e[3],e[4],e[5],e[6],e[8]) for e in events]
    expected=[(reads[0],0x30000,0,4,1,0,1),(reads[1],0x30000,0x31000,11,2,0,1),(reads[3],0x30000,0x31010,4,2,0,1),(gate,7,5,0,3,0,1)]
    assert actual==expected,(actual,expected)
    atomic_json(LAB/'result.json',dict(passed=True,exe_sha256=core.sha(exe.read_bytes()),ROM_sha256=core.sha(rom),source=code,events=events,zero_count_REP_no_read=True,ordinary_read_and_forward_reverse_copies=True,branch_prestate_observed=True,LEA_and_fetch_not_configured_as_data_reads=True,not_full_MMU_coverage=True,invisible=True,report=report))
    print('Observer calibration PASS',flush=True)
if __name__=='__main__':main()
