"""Check actual contexts and raw pixels without trusting guest pass counters."""
from v53_common import *
from inspect_installed_boot import FAT16
from collections import Counter
def addflags(a,b):
    r=(a+b)&0xffffffff
    return((a+b>0xffffffff)|((bin(r&255).count('1')%2==0)<<2)|(((a^b^r)&16)!=0)<<4|
      ((r==0)<<6)|(((r>>31)&1)<<7)|((((~(a^b)&(a^r))>>31)&1)<<11))
def main():
    name=sys.argv[1]if len(sys.argv)>1 else'DDRAW-debug386-r3';folder=OUT/name
    runtime=read(OUT/(name+'-result.json'));assert not(OUT/'active-vm.lock').exists()
    raw=(folder/'V53DD.BIN').read_bytes();words=struct.unpack('<16384I',raw)
    assert words[0]==0x53ddda7a and words[1]<340
    rows=[list(words[64+i*48:64+(i+1)*48])for i in range(words[1])]
    counts=dict(Counter(r[0]for r in rows));fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:pixels=fs.content('/V53DPX.BIN')
    finally:fs.close()
    put(folder/'V53DPX.BIN',pixels);assert len(pixels)==12*8192
    normal=[];provenance=[];failures=[]
    for case in range(3):
        w=17+case*24;h=13+case*4
        initial=bytes((x*13+y*29+7)&255 for y in range(h)for x in range(w*3));expected=bytearray(initial)
        for y in range(2,h-1):
            for x in range(2,w-1):expected[(y*w+x)*3:(y*w+x+1)*3]=initial[((y-1)*w+x-1)*3:((y-1)*w+x)*3]
        pair=[]
        for arm in [0,1]:
            bps=[r for r in rows if r[0]==1 and r[1:3]==[case,arm]]
            steps=[r for r in rows if r[0]==2 and r[1:3]==[case,arm]]
            results=[r for r in rows if r[0]==3 and r[1:3]==[case,arm]]
            prov=[r for r in rows if r[0]==13 and r[1:3]==[case,arm]]
            if not(len(bps)==1 and len(steps)==2 and len(results)==1 and len(prov)==1):
                failures.append(dict(case=case,arm=arm,reason='Missing real breakpoint, step, API result or provenance'));continue
            begin=bps[0][8:17];assert begin[0]==w-3
            expected_regs=begin[:8];expected_regs[0]=(begin[0]*3)&0xffffffff
            first=steps[0][8:17];end=steps[1][8:17]
            assert steps[0][4]==words[5]+3 and steps[1][4]==words[5]+5
            assert first[:8]==expected_regs
            signed=begin[0]if begin[0]<0x80000000 else begin[0]-2**32;overflow=not(-2**31<=signed*3<2**31)
            if arm:assert(first[8]^begin[8])&0x8d5==0
            else:assert(first[8]&0x801)==(0x801 if overflow else 0)
            expected_regs[6]=(begin[6]+begin[2])&0xffffffff;assert end[:8]==expected_regs
            assert end[8]&0x8d5==addflags(begin[6],begin[2])
            result=results[0];frame=pixels[(case*2+arm)*8192:(case*2+arm)*8192+w*h*3]
            digest=2166136261
            for value in frame:digest=((digest^value)*16777619)&0xffffffff
            assert frame==expected and result[3]==0 and result[5]==digest and result[6]==0 and result[7:10]==[2,1,w*h*3]
            p=prov[0];pointer=p[3];pitch=p[4];extent=pitch*h
            live=p[11]==0x1000 and p[13]in[0x20000,0x40000]and p[8]<=pointer and pointer+extent<=p[8]+p[10]
            disjoint=pointer+extent<=words[4]or pointer>=words[4]+words[6]
            assert live and disjoint and p[14]==p[15]+1 and p[15]>=1
            provenance.append(dict(case=case,arm=arm,pointer=pointer,pitch=pitch,allocation_base=p[9],region_size=p[10],state=p[11],protect=p[12],type=p[13],AddRef_return=p[14],Release_return=p[15],held_reference=True,live_committed_nonimage_buffer=True,buffer_disjoint_from_DDRAW_image=True))
            pair.append(dict(arm=arm,initial=begin,after_first=first,endpoint=end,returned=result[3],last_error=result[4],pixel_sha256=hashlib.sha256(frame).hexdigest()))
        if len(pair)==2:
            assert pair[0]['initial'][:8]==pair[1]['initial'][:8]
            assert pair[0]['endpoint'][:8]==pair[1]['endpoint'][:8]
            assert(pair[0]['endpoint'][8]^pair[1]['endpoint'][8])&0x8d5==0
            assert pair[0]['pixel_sha256']==pair[1]['pixel_sha256']and pair[0]['last_error']==pair[1]['last_error']
            normal.append(dict(case=case,width=w,height=h,arms=pair,all_GPR_and_six_endpoint_flags_equal=True,raw_pixel_outputs_equal=True))
    faults=[]
    for case in [100,101]:
        events=[[r for r in rows if r[0]==5 and r[1:3]==[case,arm]]for arm in [0,1]]
        results=[[r for r in rows if r[0]==6 and r[1:3]==[case,arm]]for arm in [0,1]]
        if all(len(e)==1 for e in events)and all(len(r)==1 for r in results):
            contexts=[e[0][8:22]for e in events];equal=contexts[0]==contexts[1]
            for arm in [0,1]:
                r=results[arm][0];assert r[3]==0 and r[5]==1 and r[6]==0
            faults.append(dict(case=case,observed=True,contexts=contexts,raw_14_fields_equal=equal,API_recovered=True,pixel_checks_passed=True))
            if not equal:failures.append(dict(case=case,reason='Raw exceptional contexts differ',fields=[i for i in range(14)if contexts[0][i]!=contexts[1][i]]))
        else:
            faults.append(dict(case=case,observed=False,raw_14_fields_equal=False,API_recovered=False))
            failures.append(dict(case=case,reason='Controlled protection/retry did not qualify'))
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/disk-cas-lab.img')
    try:on_disk=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert on_disk==sha(REF/'consumer-images/ddraw.dll')
    passed=runtime['diagnostic_completed']and words[2]==0 and len(normal)==3 and not failures
    result=dict(passed=passed,guest_errors=words[2],normal_pairs=normal,provenance=provenance,fault_pairs=faults,failures=failures,
      record_counts=counts,actual_breakpoints=counts.get(1,0),actual_single_steps=counts.get(2,0),
      window=[0x1b17c,0x1b181],loaded_module_base=words[4],loaded_window=words[5],loaded_size=words[6],
      source_method='DDRAW_debug_r4_v53.c',source_sha256=sha(ROOT/'DDRAW_debug_r4_v53.c'),
      journal_sha256=sha(folder/'V53DD.BIN'),pixels_sha256=sha(folder/'V53DPX.BIN'),
      on_disk_DDRAW_sha256=on_disk,on_disk_DDRAW_unmodified=True,no_system_patch_installed=True,
      RF_conformance_not_claimed=True,undefined_IMUL_flags_not_assumed_equal=True,
      profile='Authorized Performance-R53',system_admission_still_requires_reference_consumer_and_lifetime_contract=True)
    emit(name+'-analysis.json',result)
    print(json.dumps(dict(passed=passed,guest_errors=words[2],record_counts=counts,normal_pairs=len(normal),fault_pairs=faults,failures=failures)),flush=True)
if __name__=='__main__':main()
