"""Check target IDs, parameter-register cookies, byte mismatches and counts."""
from superopt_v34 import *
import profile_superopt_v34 as p
import boolean_bench_v24 as b
import os,shutil,struct
def main():
    b.BENCH=DEST/'poly-profile-calibration';b.PROFILES=[b.PROFILES[0]];b.CASES=[];b.build();vm=b.BENCH/'am386-dx40';video=vm/'roms/video/vga';video.parent.mkdir(exist_ok=True)
    if not video.exists():shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms/video/vga',video)
    prefix='mov ax,16;mov ds,ax;mov es,ax;mov ss,ax;mov fs,ax;mov gs,ax;mov esp,0x90000;cli;cld;mov esi,0x11110000;mov edi,7;mov ecx,1000;'
    at=0x10000+len(core.assemble(prefix,0x10000));code=prefix+'loop1:inc eax;dec ecx;jnz loop1;mov ecx,3000000;flushloop:nop;dec ecx;jnz flushloop;mov dword ptr [0x80000],0x35c0d00d;stop:hlt;jmp stop;'
    payload=bytearray(core.assemble(code,0x10000));payload.extend(bytes(0xe000-len(payload)));payload.extend(bytes.fromhex('0000000000000000ffff0000009acf00ffff00000092cf00'));romfile=next((vm/'roms/machines/asus386').glob('*.bin'));rom=bytearray(romfile.read_bytes());rom[0x1000:0x1000+len(payload)]=payload;romfile.write_bytes(rom)
    cfg=p.config(DEST/'poly-calibration-targets.txt',[dict(pc=at,expected='40'),dict(pc=at+1,expected='49'),dict(pc=at+3,expected='75'),dict(pc=at,expected='41')]);os.environ['NT4_PROFILE_V32_CFG']=str(cfg);os.environ['NT4_POLY_PROFILE_PCS']=format(at,'x');sys.argv=[sys.argv[0],'v34-poly-cookie-calibration','90']
    launch=p.setup(vm,DEST/'poly-profiler/86Box.exe')
    def summary(data):return dict(processes=[],bugcheck=['0x0'],marker=hex(struct.unpack_from('<I',data,0x80000)[0]))
    launch(vm_dir=vm,summary_fn=summary,stop_when=lambda r:r['marker']=='0x35c0d00d',cpu_label='am386-dx40-poly-cookie-calibration')
    file=next(cfg.parent.glob(cfg.name+'.*.jsonl'));lines=[json.loads(x) for x in file.read_text().splitlines()];r=next(r for r in reversed(lines) if r['epoch']==r['end_epoch']);assert r['version']==35 and [t[4] for t in r['targets']]==[1000,1000,0,0]
    assert r['poly_overflow']==0 and r['poly_groups']==[[0,0,0x11110000,7,1000]],r['poly_groups']
    (DEST/'poly-profiler/calibration.json').write_text(json.dumps(dict(passed=True,ordinary_counts=[1000,1000,0,0],cookie_group=r['poly_groups'],wrong_expected_byte_rejected=r['targets'][3][5]==1000,header_sha256=core.sha((DEST/'poly-profiler/nt4_profile_v32.h').read_bytes()),ROM_sha256=core.sha(rom),invisible=True),indent=2)+'\n');print('Poly cookie profiler calibration PASS',flush=True)
if __name__=='__main__':main()
