"""Independent pixel, debugger and fault-retry checks for caller-owned surfaces."""
from v53_common import *
from inspect_installed_boot import FAT16
from analyze_DDRAW_debug_v53 import addflags
from collections import Counter

def journal(path,magic):
    raw=path.read_bytes()
    assert len(raw)==65536
    words=struct.unpack('<16384I',raw)
    assert words[0]==magic and words[1]<340
    return words,[list(words[64+i*48:64+(i+1)*48]) for i in range(words[1])]

def expected(w,h):
    source=bytes((x*13+y*29+7)&255 for y in range(h) for x in range(w*3))
    result=bytearray(source)
    for y in range(2,h-1):
        for x in range(2,w-1):
            result[(y*w+x)*3:(y*w+x+1)*3]=source[((y-1)*w+x-1)*3:((y-1)*w+x)*3]
    return bytes(result)

def main():
    name=sys.argv[1]
    folder=OUT/name
    runtime=read(OUT/(name+'-result.json'))
    assert runtime['diagnostic_completed'] and not (OUT/'active-vm.lock').exists()
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:
        for filename in ['V53DBG.BIN','V53DPX.BIN']:
            put(folder/filename,fs.content('/'+filename))
    finally:fs.close()
    child,rows=journal(folder/'V53DD.BIN',0x53ddda7a)
    parent,events=journal(folder/'V53DBG.BIN',0x53dbda7a)
    assert child[3]==0x53ddd00d and parent[3]==0x53dbd00d
    creations=[r for r in rows if r[0]==15]
    evidence=dict(runtime_sha256=sha(OUT/(name+'-result.json')),
        child_journal_sha256=sha(folder/'V53DD.BIN'),debugger_journal_sha256=sha(folder/'V53DBG.BIN'),
        source_sha256=sha(ROOT/'DDRAW_owned_debug_v53.c'),
        creation_attempts=[dict(case=r[1],HRESULT=f'0x{r[2]:08x}',pointer=r[3],pitch=r[4],bytes=r[5]) for r in creations],
        raw_child_errors=child[2],raw_debugger_errors=parent[2],
        system_integration=False,system_file_modified=False)
    locks=[r for r in rows if r[0]==16]
    evidence['pointer_identity_attempts']=[dict(case=r[1],HRESULT=f'0x{r[2]:08x}',returned_pointer=r[3],returned_pitch=r[4],matches_requested=bool(r[5])) for r in locks]
    if len(creations)!=4 or any(r[2] for r in creations) or len(locks)!=4 or any(not r[5] for r in locks):
        evidence.update(status='CALLER_OWNED_SURFACE_NOT_QUALIFIED',
            fault_recovery_qualified=False,normal_api_comparison_qualified=False,
            reason='The exact provider returned S_OK but did not preserve the caller-supplied pixel pointer. The probe stopped before editing permissions or running arithmetic; no successful recovery is inferred.')
        emit(name+'-analysis.json',evidence)
        print(json.dumps(evidence),flush=True)
        return
    assert child[2]==parent[2]==0
    pixels=(folder/'V53DPX.BIN').read_bytes()
    assert len(pixels)==12*16384
    def one(kind,case,arm):
        matches=[r for r in rows if r[0]==kind and r[1:3]==[case,arm]]
        assert len(matches)==1,(kind,case,arm,len(matches))
        return matches[0]
    def frame(slot,w,h):
        data=pixels[slot*16384:slot*16384+w*h*3]
        assert data==expected(w,h),(slot,w,h)
        return hashlib.sha256(data).hexdigest()
    normal=[]
    for case in range(3):
        w,h=17+case*24,13+case*4
        states=[]
        for arm in range(2):
            bp=[r for r in events if r[0]==1 and r[1:3]==[case,arm]]
            steps=[r for r in events if r[0]==2 and r[1:3]==[case,arm]]
            att=[r for r in events if r[0]==20 and r[1:3]==[case,arm]]
            assert len(bp)==len(att)==1 and len(steps)==2
            assert att[0][4:6]==[1,5]
            code=struct.pack('<II',*att[0][24:26])[:5]
            assert code.hex()==('8d044003f2' if arm else '6bc00303f2')
            initial=bp[0][8:17];first=steps[0][8:17];last=steps[1][8:17]
            assert initial[0]==w-3
            regs=initial[:8];regs[0]=(initial[0]*3)&0xffffffff
            assert first[:8]==regs
            assert [r[4] for r in steps]==[child[5]+3,child[5]+5]
            if arm:assert (first[8]^initial[8])&0x8d5==0
            else:assert first[8]&0x801==0
            regs[6]=(initial[6]+initial[2])&0xffffffff
            assert last[:8]==regs and last[8]&0x8d5==addflags(initial[6],initial[2])
            result=one(3,case,arm)
            assert result[3]==0 and result[6:9]==[0,2,1]
            prov=one(13,case,arm)
            creation=next(r for r in creations if r[1]==case)
            assert prov[3]==creation[3] and prov[4]==creation[4]
            assert prov[3]%4096==0 and prov[9]==prov[3]
            assert prov[11]==0x1000 and prov[12]==4 and prov[13]==0x20000
            assert prov[14:16]==[2,1] and prov[3]+prov[4]*h<=prov[8]+prov[10]
            states.append(dict(initial=initial,endpoint=last,LastError=result[4],pixel_sha256=frame(case*2+arm,w,h)))
        assert states[0]['initial'][:8]==states[1]['initial'][:8]
        assert states[0]['endpoint'][:8]==states[1]['endpoint'][:8]
        assert (states[0]['endpoint'][8]^states[1]['endpoint'][8])&0x8d5==0
        assert states[0]['LastError']==states[1]['LastError']
        normal.append(dict(case=case,width=w,height=h,pairs=states))
    recovery=[]
    for fault in range(2):
        case=100+fault;pair=[]
        for arm in range(2):
            protection=one(7,case,arm);result=one(6,case,arm)
            assert protection[3]==1 and result[3]==0 and result[5:7]==[1,0]
            faults=[r for r in events if r[0]==5 and r[1:3]==[case,arm]]
            assert len(faults)==1
            r=faults[0]
            assert r[3]==(0x80000001 if fault else 0xc0000005)
            assert r[4]==r[17] and r[18]==r[3] and r[5]==2
            # Do not silently erase differing fault contexts to manufacture equality.
            pair.append(dict(arm=arm,exception_code=r[3],EIP=r[4],GPR=r[8:16],
                EFlags=r[16],exception_flags=r[19],access=r[20],address=r[21],
                HRESULT=result[3],LastError=result[4],pixel_sha256=frame(6+fault*2+arm,65,65)))
        a,b=pair
        for field in ['exception_code','EIP','GPR','exception_flags','access','address','HRESULT','pixel_sha256']:
            assert a[field]==b[field],(case,field,a[field],b[field])
        assert (a['EFlags']^b['EFlags'])&0x8d5==0
        recovery.append(dict(case=case,restored_and_retried_same_instruction=True,pairs=pair))
    locks=[r for r in rows if r[0]==16];releases=[r for r in rows if r[0]==17]
    assert len(locks)==len(releases)==4
    assert all(r[2]==0 and r[5]==1 for r in locks)
    assert all(r[2]==0 for r in releases)
    counts=Counter(r[0] for r in events)
    assert counts[1]==6 and counts[2]==12 and counts[5]==4
    evidence.update(status='PASS_CALLER_OWNED_COMPONENT',normal_api_comparison_qualified=True,
        fault_recovery_qualified=True,normal=normal,recovery=recovery,
        actual_breakpoints=counts[1],actual_single_steps=counts[2],actual_faults=counts[5],
        surface_pointer_and_pitch_identity_verified=True,surface_release_before_free_verified=True,
        canonical_DDRAW_SEH_unchanged=True,RF_conformance_not_claimed=True,
        remaining=['Allocator/serialization contract for native provider-owned surfaces',
            'API-level timing and concurrent callers','Per-candidate deployment-domain admission'])
    emit(name+'-analysis.json',evidence)
    print('PASS: owned-memory Blt pixels, six breakpoints, twelve steps and four matched fault/retry contexts',flush=True)

if __name__=='__main__':main()
