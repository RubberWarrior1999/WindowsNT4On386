"""Independent first-chance debugger contexts, code readback and API pixel oracle."""
from v53_common import *
from analyze_DDRAW_debug_v53 import addflags
from inspect_installed_boot import FAT16
from collections import Counter
def main():
    name='DDRAW-external-debug386-r1';folder=OUT/name;runtime=read(OUT/(name+'-result.json'))
    assert runtime['diagnostic_completed']and not(OUT/'active-vm.lock').exists()
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:
        for file in ['V53DBG.BIN','V53DPX.BIN']:put(folder/file,fs.content('/'+file))
    finally:fs.close()
    child=struct.unpack('<16384I',(folder/'V53DD.BIN').read_bytes());parent=struct.unpack('<16384I',(folder/'V53DBG.BIN').read_bytes())
    assert child[:4]==(0x53ddda7a,26,0,0x53ddd00d)
    assert parent[0]==0x53dbda7a and parent[2]==0 and parent[3]==0x53dbd00d
    children=[list(child[64+i*48:64+(i+1)*48])for i in range(child[1])]
    events=[list(parent[64+i*48:64+(i+1)*48])for i in range(parent[1])]
    pixels=(folder/'V53DPX.BIN').read_bytes();assert len(pixels)==12*16384
    output=[];provenance=[]
    for case in range(3):
        w=17+case*24;h=13+case*4;source=bytes((x*13+y*29+7)&255 for y in range(h)for x in range(w*3));expected=bytearray(source)
        for y in range(2,h-1):
            for x in range(2,w-1):expected[(y*w+x)*3:(y*w+x+1)*3]=source[((y-1)*w+x-1)*3:((y-1)*w+x)*3]
        pair=[]
        for arm in [0,1]:
            bp=next(r for r in events if r[0]==1 and r[1:3]==[case,arm])
            steps=[r for r in events if r[0]==2 and r[1:3]==[case,arm]];assert len(steps)==2
            att=next(r for r in events if r[0]==20 and r[1:3]==[case,arm]);assert att[4:6]==[1,5]
            code=b''.join(struct.pack('<I',v)for v in att[24:26])[:5];assert code.hex()==('8d044003f2'if arm else'6bc00303f2')
            initial=bp[8:17];first=steps[0][8:17];last=steps[1][8:17];assert initial[0]==w-3
            registers=initial[:8];registers[0]=initial[0]*3&0xffffffff;assert first[:8]==registers
            assert steps[0][4]==child[5]+3 and steps[1][4]==child[5]+5
            if arm:assert(first[8]^initial[8])&0x8d5==0
            else:assert first[8]&0x801==0
            registers[6]=(initial[6]+initial[2])&0xffffffff;assert last[:8]==registers
            assert last[8]&0x8d5==addflags(initial[6],initial[2])
            result=next(r for r in children if r[0]==3 and r[1:3]==[case,arm]);assert result[3]==0 and result[6:9]==[0,2,1]
            frame=pixels[(case*2+arm)*16384:(case*2+arm)*16384+w*h*3];assert frame==expected
            digest=2166136261
            for b in frame:digest=((digest^b)*16777619)&0xffffffff
            assert digest==result[5]
            prov=next(r for r in children if r[0]==13 and r[1:3]==[case,arm]);pointer=prov[3];pitch=prov[4];length=pitch*h
            assert prov[11]==0x1000 and prov[13]==0x20000 and prov[8]<=pointer and pointer+length<=prov[8]+prov[10]
            assert pointer+length<=child[4]or pointer>=child[4]+child[6]
            assert prov[14:16]==[2,1]
            provenance.append(dict(case=case,arm=arm,pointer=pointer,pitch=pitch,allocation_base=prov[9],region_base=prov[8],region_size=prov[10],state=prov[11],protect=prov[12],type='MEM_PRIVATE',held_surface_reference=True,AddRef_return=2,Release_return=1,buffer_disjoint_from_DDRAW_image=True))
            pair.append(dict(arm=arm,initial=initial,after_first=first,endpoint=last,loaded_bytes=code.hex(),HRESULT=result[3],LastError=result[4],pixel_sha256=hashlib.sha256(frame).hexdigest()))
        assert pair[0]['initial'][:8]==pair[1]['initial'][:8]
        assert pair[0]['endpoint'][:8]==pair[1]['endpoint'][:8]
        assert(pair[0]['endpoint'][8]^pair[1]['endpoint'][8])&0x8d5==0
        assert pair[0]['LastError']==pair[1]['LastError']and pair[0]['pixel_sha256']==pair[1]['pixel_sha256']
        output.append(dict(case=case,width=w,height=h,arms=pair,all_GPR_and_six_flags_equal_at_window_end=True))
    protections=[r for r in children if r[0]==7];assert len(protections)==4
    assert all(r[3]==0 and r[5]==87 for r in protections)
    counts=dict(Counter(r[0]for r in events));assert counts.get(1)==6 and counts.get(2)==12 and counts.get(5,0)==0
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/disk-cas-lab.img')
    try:digest=hashlib.sha256(fs.content('/WINNT/SYSTEM32/DDRAW.DLL')).hexdigest()
    finally:fs.close()
    assert digest==sha(REF/'consumer-images/ddraw.dll')
    emit('DDRAW-external-debug-analysis.json',dict(passed_component_debug_and_pixels=True,normal_pairs=output,
      actual_first_chance_breakpoints=6,actual_single_steps=12,loaded_window_readbacks=6,provenance=provenance,
      fault_recovery_qualified=False,fault_reason='Native surface-buffer protection changes returned ERROR_INVALID_PARAMETER (87); no fault was induced or counted as recovered.',
      protection_attempts=[dict(case=r[1],arm=r[2],succeeded=False,error=87,pointer=r[6])for r in protections],
      raw_child_errors=0,raw_debugger_errors=0,DDRAW_native_SEH_unchanged=True,
      old_IMUL_undefined_intermediate_flags_not_assumed_equal=True,RF_conformance_not_claimed=True,
      source_sha256=sha(ROOT/'DDRAW_external_debug_v53.c'),journal_sha256=sha(folder/'V53DD.BIN'),
      debugger_journal_sha256=sha(folder/'V53DBG.BIN'),pixels_sha256=sha(folder/'V53DPX.BIN'),
      canonical_DDRAW_file_sha256=digest,system_file_unmodified=True,system_integration=False,
      remaining=['Controlled function-level recovery on protectable owned memory','Surface allocator/ownership and serialization source contracts','Concurrency and API timing','Per-candidate admission before installation']))
    print('DDRAW native first-chance PASS: six BP, twelve steps, six byte readbacks, three pixel pairs; recovery still unqualified (error 87)',flush=True)
if __name__=='__main__':main()
