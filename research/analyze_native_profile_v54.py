"""Independent pixel oracle, lease metadata, and aggregate original-instruction counts."""
from v54_common import *
from inspect_installed_boot import FAT16
from collections import Counter

def oracle(w,h,pitch,dim,op):
    before=bytearray(pitch*h)
    for y in range(h):
        for x in range(pitch):before[y*pitch+x]=(x*13+y*29+7+op*17+dim*3)&255 if x<w*3 else 0xa5
    after=before[:];up=op in [1,2] or op in [4,5,6] and dim%2==1
    sr=[2,2,w-1,h-1] if up else [1,1,w-2,h-2]
    dr=[1,1,w-2,h-2] if up else [2,2,w-1,h-1]
    if op==2:sr[1]=dr[1]=1;sr[3]=dr[3]=h-2
    if op==3:sr[0]=dr[0]=1;sr[2]=dr[2]=w-2
    def color(x,y):return int.from_bytes(before[y*pitch+x*3:y*pitch+x*3+3],'little')
    key=color(2,2)
    if op==7:dr=[1,1,w-1,h-1]
    for y in range(dr[1],dr[3]):
        for x in range(dr[0],dr[2]):
            at=y*pitch+x*3
            if op==7:after[at:at+3]=bytes.fromhex('594131');continue
            sx,sy=sr[0]+x-dr[0],sr[1]+y-dr[1]
            if (op not in [4,6] or color(sx,sy)!=key) and (op not in [5,6] or color(x,y)==key):after[at:at+3]=before[sy*pitch+sx*3:sy*pitch+sx*3+3]
    return bytes(after)

def fnv(data):
    result=2166136261
    for b in data:result=((result^b)*16777619)&0xffffffff
    return result

def main():
    name='native-contract-profile386-r1';folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    assert not LOCK.exists() and not (OUT/'active-vm.lock').exists()
    assert meta['diagnostic_completed']
    fs=FAT16(WORK/'boot-cd-classic.img')
    try:
        for n in ['V54CNT.BIN','V54PIX.BIN']:
            if not (folder/n).exists():put(folder/n,fs.content('/'+n))
    finally:fs.close()
    j=struct.unpack('<8192I',(folder/'V54NAT.BIN').read_bytes())
    q=struct.unpack('<4096I',(folder/'V54CNT.BIN').read_bytes())
    assert j[0]==0x54a0da7a and j[2:4]==(0,0x54a0d00d)
    assert q[0]==0x54a9da7a and q[2:4]==(0,0x54a9d00d)
    assert q[6]==q[7] and q[8]==16 and q[9]==q[10]==q[12]==0 and q[13]==1
    rows=[list(j[64+i*32:64+(i+1)*32]) for i in range(j[1])]
    assert Counter(r[0] for r in rows)=={1:1,2:34,3:4,4:32,5:4,6:1,7:1}
    pixels=(folder/'V54PIX.BIN').read_bytes();assert len(pixels)==655360
    cases=[];leases=[]
    for r in rows:
        if r[0]==2:
            ptr,pitch,size=r[3:6]
            assert ptr and pitch>0 and size<=16384 and r[6]==28 and r[7]==24
            assert not(ptr<j[4]+j[5] and ptr+size>j[4])
            leases.append(dict(dimension=r[1],operation=r[2],pointer=ptr,pitch=pitch,bytes=size,
                queried_while_locked=True,first_region=dict(base=r[8],allocation_base=r[9],bytes=r[10],state=r[11],protect=r[12],type=r[13]),
                pointer_validity_after_Unlock_not_inferred=True))
        if r[0]!=4:continue
        dim,op,hr=r[1:4];w,h=r[8:10];pitch=r[7]
        item=dict(dimension=dim,operation=op,width=w,height=h,HRESULT=f'0x{hr:08x}',successful=hr==0)
        if not hr:
            expected=oracle(w,h,pitch,dim,op);actual=pixels[(dim*8+op)*16384:(dim*8+op)*16384+len(expected)]
            assert actual==expected and r[5]==0 and fnv(actual)==r[6]
            item.update(pixel_and_padding_sha256=hashlib.sha256(actual).hexdigest(),checked_bytes=len(actual))
        cases.append(item)
    for r in rows:
        if r[0]==3:assert r[2]==2 and r[3]==r[5]==r[6]==0 and r[4]&0x840==0x840 and r[7]==24
        if r[0]==5:assert r[2]==0x88760248 and r[3:6]==[0,1,0]
    sites=[]
    for i in range(16):
        phases=[];total=0
        for phase in range(12):
            r=q[64+(phase*16+i)*8:72+(phase*16+i)*8]
            assert r[0]==r[1] and r[4]==0
            phases.append(dict(phase=phase,retired=r[1],operand_min=r[2] if r[1] else None,operand_max=r[3] if r[1] else None));total+=r[1]
        sites.append(dict(RVA=q[64+i*8+6],total_retired=total,phases=phases,
            zero_count_is_not_unreachability_proof=True))
    assert sum(s['total_retired'] for s in sites)==q[7]
    additional=sorted([s for s in sites if s['RVA'] not in [0x1b14a,0x1b17c] and s['total_retired']],key=lambda s:(-s['total_retired'],s['RVA']))[:3]
    selected=[dict(RVA=s['RVA'],observed_retired=s['total_retired'],individual_saving_or_profitability_not_measured=True,
        no_image_integration_admitted=True) for s in additional]
    present=next(r for r in rows if r[0]==6);conversion=next(r for r in rows if r[0]==7)
    fs=FAT16(WORK/'disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    emit('native-contract-frequency-analysis.json',dict(passed_diagnostic_integrity=True,
        cases=cases,successful_Blt_cases=sum(c['successful'] for c in cases),failed_Blt_cases=sum(not c['successful'] for c in cases),
        checked_payload_and_padding_bytes=sum(c.get('checked_bytes',0) for c in cases),leases=leases,
        reference_retention_and_release_observed=True,IsLost_S_OK_observed=True,
        documented_NOTLOCKED_error_observed=True,native_surface_loss_or_fault_recovery_not_exercised=True,
        no_native_buffer_protection_changed=True,no_post_Unlock_buffer_access=True,
        sites=sites,selected_additional_candidates=selected,aggregate_retired=q[7],
        per_instruction_trace_generated=False,frequency_not_performance=True,
        conversion=dict(create32=f'0x{conversion[1]:08x}',create24=f'0x{conversion[2]:08x}',lock32=f'0x{conversion[3]:08x}',Blt=f'0x{conversion[4]:08x}',verified=conversion[4]==0),
        presentation=dict(GetDC=f'0x{present[2]:08x}',BitBlt_succeeded=bool(present[3]),visible=bool(present[6]),foreground=bool(present[7]),
            display_bits=present[8],display_planes=present[9],window_exact_matches=present[4],window_nearest_matches=present[10],screen_nearest_matches=present[11],pixels=present[5],
            actual_presentation_verified=present[11]==present[5] and bool(present[7])),
        source_DDRAW_sha256=digest,system_candidate_admitted=False,system_candidate_integrated=False,
        preserved_negative_error_87_and_ignored_LPSURFACE=True,
        source_sha256=sha(ROOT/'DDRAW_native_profile_r2_v54.c'),
        files=[dict(file=n,sha256=sha(folder/n)) for n in ['V54NAT.BIN','V54CNT.BIN','V54PIX.BIN']]))
    print('Native profile:',sum(c['successful'] for c in cases),'successful Blts;',q[7],'retired IMULs; selected',[(hex(c['RVA']),c['observed_retired']) for c in selected],flush=True)

if __name__=='__main__':main()
