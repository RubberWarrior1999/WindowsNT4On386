"""Check new-window native TF, exact recovery and predeclared inclusive timings."""
from v53_common import *
from inspect_installed_boot import FAT16
from analyze_DDRAW_owned_v53 import journal
from analyze_DDRAW_function_v53 import oracle
from analyze_DDRAW_debug_v53 import addflags
from collections import Counter, defaultdict
import statistics, random, math

def quantile(values, p):
    values=sorted(values);return values[int((len(values)-1)*p)]

def timing_oracle(w,h,n):
    pitch=(w*3+3)&~3;size=(pitch*h+4095)&~4095
    before=bytearray([0xa5]*size)
    for y in range(h):
        for x in range(w*3):before[y*pitch+x]=(x*13+y*29+7)&255
    after=before[:]
    for y in range(2,h-1):
        for x in range(2,w-1):
            k=min(x-1,y-1,n)
            after[y*pitch+x*3:y*pitch+x*3+3]=before[(y-k)*pitch+(x-k)*3:(y-k)*pitch+(x-k)*3+3]
    fnv=2166136261
    for value in after:fnv=((fnv^value)*16777619)&0xffffffff
    return fnv

def main():
    name=sys.argv[1];folder=OUT/name;meta=read(OUT/(name+'-result.json'))
    assert meta['diagnostic_completed'] and not (OUT/'active-vm.lock').exists()
    assert meta['diagnostic_exe_sha256']==read(OUT/'DDRAW-function-timing-build.json')['exe_sha256']
    fs=FAT16(OUT/'DDRAW-debug386-r1/vm/boot-cd-classic.img')
    try:
        for filename in ['V53DBG.BIN','V53DPX.BIN','V53TIM.BIN']:
            target=folder/filename;data=fs.content('/'+filename)
            if target.exists():assert target.read_bytes()==data
            else:put(target,data)
    finally:fs.close()
    child,rows=journal(folder/'V53DD.BIN',0x53ddda7a)
    parent,events=journal(folder/'V53DBG.BIN',0x53dbda7a)
    assert child[2]==parent[2]==0 and child[3]==0x53ddd00d and parent[3]==0x53dbd00d
    pixels=(folder/'V53DPX.BIN').read_bytes();assert len(pixels)==16*16384
    def one(pool,kind,case,arm):
        found=[r for r in pool if r[0]==kind and r[1:3]==[case,arm]]
        assert len(found)==1,(kind,case,arm,len(found));return found[0]
    normal=[]
    for case in range(3):
        w,h=17+24*case,13+4*case;endpoints=[]
        for arm in range(3):
            result=one(rows,3,case,arm);bp=one(events,1,case,arm);att=one(events,20,case,arm)
            assert result[3:5]==[0,0x53535353] and result[6:9]==[0,3,1]
            assert att[4:6]==[1,8]
            expected=bytes.fromhex('8d04400fafcb03c8' if arm==2 else '6bc0030fafcb03c8')
            assert struct.pack('<II',*att[24:26])==expected
            steps=[r for r in events if r[0]==2 and r[1:3]==[case,arm]]
            # kind-20 field 3 is the diagnostic phase; field 6 is the code address.
            assert len(steps)==3 and [r[4] for r in steps]==[att[6]+3,att[6]+6,att[6]+8]
            initial=bp[8:17];regs=initial[:8];regs[0]=(regs[0]*3)&0xffffffff
            assert steps[0][8:16]==regs
            if arm==2:assert (steps[0][16]^initial[8])&0x8d5==0
            regs[1]=(regs[1]*regs[3])&0xffffffff
            assert steps[1][8:16]==regs
            add_a,add_b=regs[1],regs[0];regs[1]=(add_a+add_b)&0xffffffff
            assert steps[2][8:16]==regs and steps[2][16]&0x8d5==addflags(add_a,add_b)
            data=oracle(w,h);slot=case*3+arm
            assert pixels[slot*16384:slot*16384+len(data)]==data
            endpoints.append(steps[2][8:17])
        assert all(x[:8]==endpoints[0][:8] and (x[8]^endpoints[0][8])&0x8d5==0 for x in endpoints)
        normal.append(dict(width=w,height=h,all_three_endpoints_and_pixels_equal=True))
    faults=[]
    for case in [100,101]:
        a,b=[one(events,5,case,arm)for arm in [0,2]]
        assert a[3:]==b[3:] and a[3]==(0xc0000005 if case==100 else 0x80000001)
        for index,arm in enumerate([0,2]):
            result=one(rows,6,case,arm);assert result[3:7]==[0,0x53535353,1,0] and result[8]==0
            data=oracle(65,65);slot=9+(case-100)*2+index
            assert pixels[slot*16384:slot*16384+len(data)]==data
        faults.append(dict(case=case,full_exception_context_equal=True,recovered=True))
    counts=Counter(r[0]for r in events);assert counts[1]==9 and counts[2]==27 and counts[5]==4
    raw=(folder/'V53TIM.BIN').read_bytes();assert len(raw)==131072
    words=struct.unpack('<32768I',raw)
    assert words[:6]==(0x5354da7a,576,0,0x5354d00d,1193182,0)
    records=[list(words[64+i*32:64+(i+1)*32])for i in range(words[1])]
    groups=defaultdict(list);addresses=defaultdict(set)
    for r in records:
        dim,w,h,n,pair,order,group,phase,arm=r[:9]
        assert (w,h)==((4,4)if dim==0 else(17,13)) and n in [64,256,1024]
        expected_arm=(((phase^(phase>>1))&1)^order)*2 if pair==0 else (0 if pair==1 else 2)
        assert arm==expected_arm and r[10]<0x80000000 and r[11:13]==[0,0]
        assert r[13]==timing_oracle(w,h,n) and r[14:16]==[0x40048d if arm else 0x3c06b]*2
        assert r[21:23]==[1,1]
        groups[(dim,n,pair,order,group)].append(r)
        addresses[dim].add(tuple(r[16:21]))
    assert len(groups)==144 and all(len(x)==1 for x in addresses.values())
    hz=meta['CPU']['hz'];assert hz==40_000_000
    cells=defaultdict(list)
    for (dim,n,pair,order,group),rs in groups.items():
        assert sorted(r[7]for r in rs)==[0,1,2,3]
        ticks=[r[9]+(r[10]<<32)for r in sorted(rs,key=lambda r:r[7])]
        delta=(ticks[0]+ticks[3]-ticks[1]-ticks[2])/2
        if order:delta=-delta
        cells[(dim,n,pair)].append(delta*hz/words[4]/n)
    summaries=[]
    for (dim,n,pair),values in sorted(cells.items()):
        summaries.append(dict(dimension=dim,length=n,pair=pair,groups=len(values),
            median_cycles=statistics.median(values),min_cycles=min(values),max_cycles=max(values),all_group_differences_cycles=values))
    ab=cells[(0,1024,0)];aa=cells[(0,1024,1)]+cells[(0,1024,2)]
    rng=random.Random(5301)
    boot=[statistics.median(rng.choices(ab,k=len(ab)))for _ in range(20000)]
    median=statistics.median(ab);lower=quantile(boot,.025);aa95=quantile([abs(x)for x in aa],.95)
    positive=sum(x>0 for x in ab)/len(ab)
    gates=dict(median_over_one_cycle=median>1,lower95_over_one_cycle=lower>1,
        positive_fraction_at_least_90pct=positive>=.9,AA_p95_below_half_AB=aa95<median/2)
    emit(name+'-timing-analysis.json',dict(passed_functional_and_debug=True,actual_breakpoints=9,
        actual_single_steps=27,actual_faults_recovered=4,normal=normal,recovery=faults,
        new_extra_window_TF_closed_for_observed_states=True,records=576,cells=summaries,
        primary=dict(median_cycles=median,bootstrap_lower95_cycles=lower,
            positive_group_fraction=positive,absolute_AA_p95_cycles=aa95,gates=gates,
            per_boot_precision_gate_passed=all(gates.values())),
        timing_scope='Inclusive native internal function: original versus combined 1B14A+1B17C; no API or global speed claim',
        all_outliers_retained=True,unqualified_exclusive_subtraction=False,
        independent_boots_required=2,system_admitted=False,system_integrated=False,
        files=[dict(path=str((folder/f).relative_to(ROOT)),sha256=sha(folder/f))for f in ['V53DD.BIN','V53DBG.BIN','V53DPX.BIN','V53TIM.BIN']],
        source_sha256=sha(ROOT/'DDRAW_function_timing_v53.c'),CPU=meta['CPU']))
    print('Checked native TF/recovery and all 576 timing records:',gates,flush=True)

if __name__=='__main__':main()
