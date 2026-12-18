"""Independent packed-row oracle and honest IME availability classification."""
from v51_common import *
from collections import Counter

def fnv(data):
    h=2166136261
    for value in data:h=((h^value)*16777619)&0xffffffff
    return h

def expected(w,h,b,test):
    src=bytes((x*13+y*29+7)&255 for y in range(h)for x in range(w*b))
    out=bytearray(src if 1<=test<=5 else bytes([0xcd])*(w*h*b))
    sr=[1,1,w-2,h-2];dr=[2,2,w-1,h-1]
    if test in [2,4]:sr[1]=2;sr[3]=h-1;dr[1]=1;dr[3]=h-2
    if test in [3,4]:sr[0]=2;sr[2]=w-1;dr[0]=1;dr[2]=w-2
    if test==5:dr=sr[:]
    if test in [6,8]:sr=[0,0,w,h];dr=sr[:]
    spans=[[2,2,w//2,h-2],[w//2+2,3,w-2,h-3]]if test==6 else [dr]
    color=(0x0055aa77).to_bytes(4,'little')[:b]
    for left,top,right,bottom in spans:
        for y in range(top,bottom):
            start=(y*w+left)*b;length=(right-left)*b
            if test==7:out[start:start+length]=color*(right-left)
            else:
                source=((y-dr[1]+sr[1])*w+left-dr[0]+sr[0])*b
                out[start:start+length]=src[source:source+length]
    return fnv(out)

def main():
    name=sys.argv[1];folder=OUT/name;path=folder/'V51DD.BIN'
    w=struct.unpack('<65536I',path.read_bytes());assert w[0]==0x5104da7a and w[3]==0x5104d00d
    rows=[w[64+i*12:76+i*12]for i in range(w[1])]
    requests=[r for r in rows if r[0]==14];checks=[r for r in rows if r[0]==15]
    failures=[];verified=[]
    for r in checks:
        _,selection,bits,width,test,hr,bad,observed,pitch,height,extent,_=r
        key=(selection,bits,width,test)
        matching=[q for q in requests if tuple(q[1:5])==key];assert len(matching)==1 and matching[0][5]==0
        b=bits//8;assert extent==width*height*b and abs(struct.unpack('<i',struct.pack('<I',pitch))[0])>=width*b
        oracle=expected(width,height,b,test)
        good=hr==0 and bad==0 and observed==oracle
        entry=dict(selection=selection,bits=bits,width=width,height=height,test=test,
            lock_HRESULT=hr,guest_pixel_mismatches=bad,observed_hash=observed,host_oracle_hash=oracle,
            pixels_checked=width*height,guest_pitch=pitch,passed=good)
        verified.append(entry)
        if not good:failures.append(entry)
    assert len(checks)==sum(r[5]==0 for r in requests)
    ime=[list(r)for r in rows if r[0]>=30]
    text=next((r for r in ime if r[0]==33),None);attrs=next((r for r in ime if r[0]==34),None)
    composition=bool(text and text[1]and text[3]==8 and text[4:8]==[78,84,52,88]and attrs and attrs[1]and attrs[3]==4 and attrs[4:8]==[0,1,1,0])
    result=dict(journal_sha256=sha(path),completed=True,guest_errors=w[2],rows=w[1],
        record_kinds=dict(Counter(r[0]for r in rows)),Blt_attempts=len(requests),
        Blt_successes=len(checks),Blt_unsupported_or_failed=[list(r)for r in requests if r[5]!=0],
        surface_or_clipper_errors=[list(r)for r in rows if r[0]in[10,11,13]and r[5]!=0],
        checked_pixels=sum(r['pixels_checked']for r in verified),
        byte_pixels_checked_including_outside_rectangle=True,
        independent_host_packed_row_hash_crosschecks=verified,host_oracle_failures=failures,
        guest_comparison_is_pixel_bytes_not_only_hash=True,FNV_not_a_cryptographic_integrity_certificate=True,
        all_supported_blits_functional_passed=not failures and w[2]==0,
        formats=sorted(set(r['bits']for r in verified)),tests=sorted(set(r['test']for r in verified)),
        IME_rows=ime,IME_composition_text_and_attributes_confirmed=composition,
        IME_missing_capability_is_not_a_composition_success=True,
        cold_target_counts_require_separate_profile_analysis=True,
        repaint_API_calls_executed=16,repaint_presentation_or_FPS_not_measured=True,
        system_optimization_integrated=False)
    emit(name+'-functional-analysis.json',result)
    print(json.dumps(dict(blits=len(requests),verified=len(verified),pixels=result['checked_pixels'],
        guest_errors=w[2],host_oracle_failures=len(failures),IME_confirmed=composition,IME_rows=ime)),flush=True)

if __name__=='__main__':main()
