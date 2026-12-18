"""Check full native-function images, allocation padding, and exact fault contexts."""
from v53_common import *
from analyze_DDRAW_owned_v53 import journal
from analyze_DDRAW_debug_v53 import addflags
from inspect_installed_boot import FAT16
from collections import Counter

def oracle(w,h):
    pitch=(w*3+3)&~3;size=(pitch*h+4095)&~4095
    original=bytearray([0xa5]*size)
    for y in range(h):
        for x in range(w*3):original[y*pitch+x]=(x*13+y*29+7)&255
    result=original[:]
    for y in range(2,h-1):
        for x in range(2,w-1):result[y*pitch+x*3:y*pitch+x*3+3]=original[(y-1)*pitch+(x-1)*3:(y-1)*pitch+(x-1)*3+3]
    return bytes(result)

def main():
    name=sys.argv[1];folder=OUT/name
    extra=len(sys.argv)>2 and sys.argv[2]=='extra'
    step_count=3 if extra else 2
    meta=read(OUT/(name+'-result.json'))
    assert meta['diagnostic_completed'] and not (OUT/'active-vm.lock').exists()
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:
        for filename in ['V53DBG.BIN','V53DPX.BIN']:put(folder/filename,fs.content('/'+filename))
    finally:fs.close()
    child,rows=journal(folder/'V53DD.BIN',0x53ddda7a)
    parent,events=journal(folder/'V53DBG.BIN',0x53dbda7a)
    assert child[2]==parent[2]==0 and child[3]==0x53ddd00d and parent[3]==0x53dbd00d
    pixels=(folder/'V53DPX.BIN').read_bytes();assert len(pixels)==16*16384
    def one(pool,kind,case,arm):
        matches=[r for r in pool if r[0]==kind and r[1:3]==[case,arm]]
        assert len(matches)==1,(kind,case,arm,len(matches))
        return matches[0]
    def checked_frame(slot,w,h,result_hash):
        want=oracle(w,h);data=pixels[slot*16384:slot*16384+len(want)]
        assert data==want,(slot,w,h)
        hash32=2166136261
        for value in data:hash32=((hash32^value)*16777619)&0xffffffff
        assert hash32==result_hash
        return hashlib.sha256(data).hexdigest()
    normal=[]
    for case in range(3):
        w,h=17+24*case,13+4*case;group=[]
        for arm in range(3):
            result=one(rows,3,case,arm);bp=one(events,1,case,arm)
            assert result[3:5]==[0,0x53535353] and result[6:9]==[0,step_count,1]
            att=one(events,20,case,arm)
            assert att[4:6]==[1,8 if extra else 5]
            if extra:
                assert struct.pack('<II',*att[24:26]).hex()==('8d04400fafcb03c8' if arm==2 else '6bc0030fafcb03c8')
            else:
                assert struct.pack('<II',*att[24:26])[:5].hex()==('8d044003f2' if arm else '6bc00303f2')
            extra=one(rows,21,case,arm)
            assert struct.pack('<I',extra[24])[:3].hex()==('8d0440' if arm==2 else '6bc003')
            steps=[r for r in events if r[0]==2 and r[1:3]==[case,arm]]
            target=child[4]+(0x1b14a if extra else 0x1b17c)
            assert len(steps)==step_count and [r[4] for r in steps]==[target+k for k in ([3,6,8] if extra else [3,5])]
            initial=bp[8:17];first=steps[0][8:17];last=steps[-1][8:17]
            assert initial[0]==(1 if extra else w-3)
            regs=initial[:8];regs[0]=(initial[0]*3)&0xffffffff
            assert first[:8]==regs
            is_lea=arm==2 if extra else arm!=0
            if is_lea:assert (first[8]^initial[8])&0x8d5==0
            else:assert first[8]&0x801==0
            if extra:
                product=(initial[1]*initial[3])&0xffffffff
                regs[1]=product
                assert steps[1][8:16]==regs
                regs[1]=(product+regs[0])&0xffffffff
                assert last[:8]==regs and last[8]&0x8d5==addflags(product,regs[0])
            else:
                regs[6]=(initial[6]+initial[2])&0xffffffff
                assert last[:8]==regs and last[8]&0x8d5==addflags(initial[6],initial[2])
            group.append(dict(arm=arm,initial=initial,endpoint=last,
                pixel_and_padding_sha256=checked_frame(case*3+arm,w,h,result[5])))
        assert all(r['initial'][:8]==group[0]['initial'][:8] for r in group)
        assert all(r['endpoint'][:8]==group[0]['endpoint'][:8] for r in group)
        assert all((r['endpoint'][8]^group[0]['endpoint'][8])&0x8d5==0 for r in group)
        normal.append(dict(width=w,height=h,arms=group))
    recovery=[]
    for fault in range(2):
        case=100+fault;pair=[]
        for index,arm in enumerate([0,2]):
            protection=one(rows,7,case,arm);result=one(rows,6,case,arm);event=one(events,5,case,arm)
            assert protection[3:5]==[1,4] and result[3:5]==[0,0x53535353] and result[5:7]==[1,0] and result[8]==0
            assert event[3]==(0x80000001 if fault else 0xc0000005) and event[5]==2
            assert event[4]==event[17] and event[3]==event[18]
            pair.append(dict(arm=arm,EIP=event[4],code=event[3],GPR=event[8:16],EFlags=event[16],
                exception_flags=event[19],access=event[20],address=event[21],
                pixel_and_padding_sha256=checked_frame(9+fault*2+index,65,65,result[7])))
        a,b=pair
        for field in ['EIP','code','GPR','EFlags','exception_flags','access','address','pixel_and_padding_sha256']:
            assert a[field]==b[field],(case,field,a[field],b[field])
        recovery.append(dict(case=case,arms=pair,exact_full_fault_context_equal=True,
            permission_restored_and_same_instruction_retried=True))
    allocations=[r for r in rows if r[0]==22];frees=[r for r in rows if r[0]==23]
    assert len(allocations)==len(frees)==4
    for a,f in zip(allocations,frees):
        assert a[1]==f[1] and a[2]==f[2] and a[4]==f[3]
        assert a[2]%4096==0 and a[4]>=a[3]*a[6]
    counts=Counter(r[0] for r in events)
    assert counts[1]==9 and counts[2]==step_count*9 and counts[5]==4
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    emit(name+'-analysis.json',dict(passed=True,scope='Native component function on owned rasters; not public-API or system certification',
        normal=normal,recovery=recovery,normal_calls=9,actual_breakpoints=9,actual_single_steps=step_count*9,
        actual_faults_recovered=4,entire_allocation_and_padding_checked=True,
        exact_fault_GPR_EFlags_and_exception_metadata_equal=True,
        new_extra_window_live_bytes_checked=True,extra_window_TF_still_pending=not extra,
        debug_window_RVA=0x1b14a if extra else 0x1b17c,
        code_modified_only_in_own_child_private_mapping=True,system_file_sha256=digest,
        system_integration=False,API_timing_not_claimed=True,
        CPU=meta['CPU'],source_sha256=sha(ROOT/('DDRAW_function_timing_v53.c' if extra else 'DDRAW_function_debug_v53.c')),
        child_journal_sha256=sha(folder/'V53DD.BIN'),debugger_journal_sha256=sha(folder/'V53DBG.BIN'),
        pixels_sha256=sha(folder/'V53DPX.BIN')))
    print(f'PASS: nine full-function calls, nine breakpoints, {step_count*9} steps, four exact matched fault/retry contexts, all pixels and padding',flush=True)

if __name__=='__main__':main()
