"""Independently check native API blits, lifetime and disjoint worker surfaces."""
from v53_common import *
from collections import Counter
from inspect_installed_boot import FAT16

def expected_hash(width,height,pitch,worker):
    assert pitch>=width*3
    initial=bytearray(pitch*height)
    for y in range(height):
        for x in range(pitch):initial[y*pitch+x]=(x*13+y*29+7+23+worker*31)&255 if x<width*3 else 0xa5
    memory=initial[:]
    for y in range(2,height-1):
        for x in range(2,width-1):memory[y*pitch+x*3:y*pitch+x*3+3]=initial[(y-1)*pitch+(x-1)*3:(y-1)*pitch+(x-1)*3+3]
    value=2166136261
    for b in memory:value=((value^b)*16777619)&0xffffffff
    return value

def main():
    name=sys.argv[1];folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    assert not (OUT/'active-vm.lock').exists() and meta['diagnostic_completed']
    build=read(OUT/'DDRAW-concurrency-build.json');protocol=read(OUT/'DDRAW-concurrency-predeclared.json')
    assert meta['diagnostic_exe_sha256']==build['exe_sha256']
    raw=(folder/'V53CON.BIN').read_bytes();assert len(raw)==16384
    words=struct.unpack('<4096I',raw)
    assert words[0]==0x53c0da7a and words[2:4]==(0,0x53c0d00d)
    rows=[list(words[64+i*16:64+(i+1)*16]) for i in range(words[1])]
    assert Counter(r[0] for r in rows)=={1:3,2:6,3:18,4:6,5:18,6:18}
    def one(kind,arm,worker=None,case=None):
        found=[r for r in rows if r[0]==kind and r[1]==arm and (worker is None or r[2]==worker) and (case is None or r[3]==case)]
        assert len(found)==1,(kind,arm,worker,case,len(found))
        return found[0]
    arms=[];total_calls=total_checks=0
    for arm in range(3):
        code=one(1,arm);base=code[2]-0x1b17c;assert code[3]==base+0x1b14a
        assert struct.pack('<II',*code[8:10])[:5].hex()==('8d044003f2' if arm else '6bc00303f2')
        assert struct.pack('<I',code[10])[:3].hex()==('8d0440' if arm==2 else '6bc003')
        ranges=[];workers=[];thread_ids=[]
        for worker in range(2):
            factory=one(2,arm,worker);assert factory[3]==0 and factory[4]
            joined=one(4,arm,worker);assert joined[3:6]==[0,0,72] and joined[7]==0
            total_calls+=joined[5];total_checks+=joined[6]
            checks=0;surfaces=[];worker_threads=set()
            for case in range(3):
                width,height=protocol['dimensions'][case]
                created=one(3,arm,worker,case);observed=one(5,arm,worker,case);released=one(6,arm,worker,case)
                assert created[4]==0 and created[5] and created[6]==2
                image=pe((REF/'consumer-images/ddraw.dll').read_bytes())
                assert base<=created[7]<base+image.OPTIONAL_HEADER.SizeOfImage
                pointer,pitch,hash32,thread_id=observed[4:8]
                assert pointer and pitch==(width*3+3)&~3
                assert hash32==expected_hash(width,height,pitch,worker)
                assert released[4:6]==[1,0] and released[6]==thread_id and thread_id!=code[4]
                worker_threads.add(thread_id);ranges.append((pointer,pointer+pitch*height,worker,case))
                checks+=24*pitch*height
                surfaces.append(dict(width=width,height=height,pointer=pointer,pitch=pitch,final_pixel_and_padding_FNV=hash32))
            assert len(worker_threads)==1 and joined[6]==checks
            thread_ids.append(next(iter(worker_threads)))
            workers.append(dict(worker=worker,thread_id=thread_ids[-1],calls=72,checked_bytes=checks,surfaces=surfaces))
        assert len(set(thread_ids))==2
        for i,a in enumerate(ranges):
            for b in ranges[i+1:]:assert a[1]<=b[0] or b[1]<=a[0],(a,b)
        arms.append(dict(arm=arm,main_thread_id=code[4],workers=workers,
            all_six_surface_payloads_disjoint=True,code_patched_before_worker_creation_only=True,
            worker_join_before_surface_release=True))
    assert total_calls==protocol['expected_calls']==432
    for worker in range(2):
        assert arms[0]['workers'][worker]['surfaces'] and all(
            [s['final_pixel_and_padding_FNV'] for s in a['workers'][worker]['surfaces']]==
            [s['final_pixel_and_padding_FNV'] for s in arms[0]['workers'][worker]['surfaces']] for a in arms)
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    emit(name+'-analysis.json',dict(passed=True,scope=protocol['scope'],arms=arms,
        calls=total_calls,checked_payload_and_padding_bytes=total_checks,guest_errors=0,
        distinct_worker_threads_per_arm=2,barrier_released_after_both_workers_ready=True,
        no_simultaneous_shared_surface_pixel_ownership_tested=True,
        arbitrary_concurrent_lifetimes_and_all_interleavings_not_proved=True,
        loaded_code_bytes_checked=True,system_DDRAW_sha256=digest,
        system_file_unchanged=True,system_integration=False,system_admission_not_implied=True,
        source_sha256=build['source_sha256'],journal_sha256=sha(folder/'V53CON.BIN'),CPU=meta['CPU']))
    print('PASS: 432 native API Blt calls, three variants, two workers, disjoint surfaces, exact pixel/padding oracles and joined lifetimes',flush=True)

if __name__=='__main__':main()
