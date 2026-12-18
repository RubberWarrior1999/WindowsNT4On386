"""Create separately versioned, local-only PIT banks using the prequalified 386 instrumentation."""
from lab import *
import subprocess
require_work_window('prepare-two-xadd-banks',80)
assert read(OUT/'proofs.json')['passed'] and not LOCK.exists()
ck=read(ROOT/read(PREVIOUS/'checkpoints/latest.json')['checkpoint'])
for filename in ('EA_FLAG_gap4_PIT_v59.py','analyze_EA_FLAG_gap4_PIT_v59.py','vm_preflight_v59.py'):
    assert sha(ROOT/filename)==next(f['sha256'] for f in ck['artifacts'] if f['path']==filename)
def copy(source,dest,changes):
    data=(ROOT/source).read_text(encoding='utf8').replace('from v59_common import *','from lab import *')
    for a,b in changes:
        assert a in data,a
        data=data.replace(a,b)
    compile(data,dest,'exec');put(OUT/dest,data.encode())
copy('vm_preflight_v59.py','idle.py',[('v58-only','S30-only')])
for size in (19,5):
    variant=f'gap{size}'
    meta=read(OUT/'layout.json')['layouts'][str(size)]
    assert sha(OUT/f'xadd-{variant}.bin')==meta['body_sha256']
    label=('PIC ADD EAX delta and compact EA, shifted helper return to F733A' if size==19 else 'EA fold with both calls fixed')+' and 11-byte EAX FLAGS merge'
    copy('EA_FLAG_gap4_PIT_v59.py',variant+'.py',[
        ("(PARENT/'atomic-FLAG-gap4/EA-flags-gap4-selected87.bin')",f"(OUT/'xadd-{variant}.bin')"),
        ('from vm_preflight_v59 import','from idle import'),('v58-EA','S30-EA'),('gap4',variant),
        ('4byte isolated',f'{size}byte isolated'),('4B unreachable',f'{size}B unreachable'),
        ('18byte EA fold plus compact12byte FLAGS selection;',label+';'),('helper, CALLs, native','helper body, native')])
    copy('analyze_EA_FLAG_gap4_PIT_v59.py','analyze_'+variant+'.py',[('gap4',variant),('2variants x4arithmetic seeds','1candidate x4arithmetic seeds'),('real_paging_target_and_64bit_carry_checked','real_paging_target_and_32bit_addition_checked')])
    for kind in ('qualification','measurement'):
        subprocess.run([sys.executable,'-B',str(OUT/(variant+'.py')),'build',kind],check=True,cwd=ROOT)
    prev=PARENT/'atomic-EA-PIT/qualification'
    assert read(prev/'r1-analysis.json')['qualification_pass']
    orig=read(prev/'predeclared.json')['body_hashes'][0]
    for kind in ('qualification','measurement'):
        where=OUT/('atomic-EA-FLAG-'+variant+'-PIT')/kind
        plan=read(where/'predeclared.json')
        assert plan['body_hashes']==[orig,meta['body_sha256']]
        rom=where/'template/roms/machines/asus386/ASUS_ISA-386C_BIOS.bin'
        assert sha(rom)==plan['ROM_sha256']
        assert plan['expected_records']==(4 if kind=='qualification' else 384)
        payload=(where/'payload.bin').read_bytes()
        assert payload[0x4400:0x4400+87]==(OUT/('xadd-'+variant+'.bin')).read_bytes()
        assert payload[0x5400:0x5400+529]==(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
        assert payload in rom.read_bytes()
emit('protocol.json',dict(time_UTC=utcnow(),new_only=[19,5],reused_original_controls=sha(prev/'r1-analysis.json'),reference=orig,exe=sha(ROOT/'performance-v50/observer-r1/86Box.exe'),shared_lock=str(LOCK),no_guest_disks=True,layout=sha(OUT/'layout.json'),qualified_before_timing=True,independent_comparisons_to_original=True,plans={str(p.relative_to(OUT)):sha(p) for p in OUT.glob('atomic-*/**/predeclared.json')}))
