"""Keep successful transport, component checks, exceptions and promotion separate."""
from v44_common import *
import statistics as st,collections
MASK=0x8d5

def flags(x,y):
    r=(x+y)&0xffffffff
    return (int(x+y>0xffffffff)|((int((r&255).bit_count()%2==0))<<2)|(((x^y^r)&16))|(int(r==0)<<6)|((r>>31)<<7)|(((~(x^y)&(x^r))>>31&1)<<11))

def decrement_flags(x):
    r=(x-1)&0xffffffff
    return (flags(x,0xffffffff)&~16)|((x^1^r)&16)

def one(folder):
    r=read(folder/'windows-result.json');s=r['V43'];assert s[2]==0x43b0d00d and s[10]==60 and s[52]==48 and s[55]==1 and s[54]==14336 and s[53]<4
    records=[];api=[];pairs=[];negatives=[];csr=[]
    for n in range(60):
        x=s[128+n*40:168+n*40];op,v,scenario,seed,word,faults,done,issues=x[:8];observed=x[8:24];fault=x[24:40]
        if issues:negatives.append(dict(op=op,variant=v,scenario=scenario,issues=issues,exception=hex(fault[12])))
        if v==1:assert issues==0
        if done:
            delta=0xffffffff if op==0 else 1;mask=MASK&~1 if op==0 else MASK
            expected_flags=decrement_flags(seed)if op==0 else flags(seed,delta)
            assert (observed[8]&mask)==(expected_flags&mask),(folder.name,n,'CSR flags')
        csr.append(dict(op=op,variant=v,scenario=scenario,completed=done,faults=faults,issues=issues,exception=hex(fault[12]),fault_PC=hex(fault[9]),access=fault[14],fault_address=hex(fault[15]),EFLAGS=hex(observed[8])))
    for n in range(36):
        x=s[2600+n*20:2620+n*20];op,v,seed,word,delta,done=x[:6];a=x[6:18];d=1 if op==0 else 0xffffffff if op==1 else delta
        assert done==1 and x[18]==0 and word==(seed+d)&0xffffffff
        expected=[seed if op==2 else word,x[19],0x24681357,0x13572468,a[4],0x12345678,0x31415926,0x27182818]
        assert a[:8]==expected,(folder.name,n,'complete GPRs except independently checked ESP')
        expected_flags=decrement_flags(seed)if op==1 else flags(seed,d)
        assert a[8]&MASK==expected_flags,(folder.name,n,'all six arithmetic flags')
        api.append(dict(op=op,variant=v,seed=seed,return_value=a[0],memory=word,ESP=a[4],EFLAGS=a[8],CS=a[10],SS=a[11]))
    for op in range(3):
        for n in range(6):
            a,b=api[op*12+n],api[op*12+6+n];assert a['ESP']==b['ESP'] and a['CS']==b['CS'] and a['SS']==b['SS']
            pairs.append(dict(op=op,seed=a['seed'],EFLAGS_XOR=a['EFLAGS']^b['EFLAGS'],RF_difference=bool((a['EFLAGS']^b['EFLAGS'])&0x10000),other_nonarithmetic_difference=(a['EFLAGS']^b['EFLAGS'])&~(MASK|0x10000)))
    assert all(p['other_nonarithmetic_difference']==0 for p in pairs)
    hz=r['effective_cpu_model']['hz'];freq=s[8]+(s[9]<<32);assert freq==1193182
    for op in range(3):
        groups=[[],[]];blocks=[]
        for b in range(16):
            x=s[3400+(op*16+b)*8:3408+(op*16+b)*8];case,v,block,n,lo,hi,word,checksum=x;assert (case,block,v,n)==(op,b,(b^(b>>1))&1,256)
            delta=1 if op==0 else -1 if op==1 else 7;assert word==(delta*n)&0xffffffff
            want=n*(n+1)//2 if op==0 else -n*(n+1)//2 if op==1 else 7*n*(n-1)//2
            assert checksum==want&0xffffffff
            ticks=(lo+(hi<<32))/n;groups[v].append(ticks);blocks.append(dict(variant=v,ticks=ticks))
        a,b=map(st.median,groups);deltas=[]
        for i in range(0,16,4):
            group=blocks[i:i+4];deltas.append((st.mean(x['ticks']for x in group if x['variant']==0)-st.mean(x['ticks']for x in group if x['variant']==1))*hz/freq)
        records.append(dict(op=op,old_cycles=a*hz/freq,new_cycles=b*hz/freq,cycles_saved=(a-b)*hz/freq,ABBA_saved_cycles=deltas,all_four_groups_faster=all(x>0 for x in deltas),old_PIT_ticks_per_call=groups[0],new_PIT_ticks_per_call=groups[1],scope='complete Ring3 C-call path with common loop and amortized QPC; not exclusive #UD handler time'))
    frequencies=[];kbase=pe((OUT/'sources/kernel32.dll').read_bytes()).OPTIONAL_HEADER.ImageBase
    for g in r['profiler43_live']['groups']:
        for x in g['rows']:
            if x['pc']not in [kbase+0x512e,kbase+0x511a,kbase+0x5169]:continue
            cls='DIRECTED_CONCURRENCY'if x['phase']==730 else 'FULL_CALL_MICROBENCHMARK'if 700<=x['phase']<=702 else 'API_EDGE_TEST'if 600<=x['phase']<=602 else 'UNTAGGED_NOT_BOOT_ONLY'if x['phase']==0 else 'OTHER_BOUNDED_WORKLOAD_PHASE'
            frequencies.append(dict(x,canonical_module='kernel32.dll',rva=x['pc']-kbase,workload_class=cls,not_new_instruction_site=True,exclusive_cost_measured=False,identity_generation_validated=x['identity_status']==1,whole_interval_image_lifetime_certified=False))
    return dict(folder=folder.name,actual_CPU=r['effective_cpu_model'],qualified=r['CPU_qualified'],component_transport_completed=True,CSR=csr,CSR_native_pass=30,CSR_old_exception_negatives=negatives,API_register_and_arithmetic_flags_cases=36,API_nonarithmetic_pairs=pairs,measurements=records,frequencies=frequencies,heap_lock_unlock_allocation_iterations=s[32],concurrent_threads=4,concurrent_iterations_each=512,concurrent_final=14336,prototype_resident_RW_page_locked=True,prototype_installed_as_export=False,live_CSRSS_patched=False,full_debug_and_exception_contract_certified=False,guest_clean_shutdown=False)

def main():
    rows=[one(p.parent)for p in sorted((OUT/'windows').glob('*-B[23]/windows-result.json'))]
    assert len(rows)==6,(len(rows),'need five profiles and independent Am386 repeat')
    emit('component-analysis.json',dict(rows=rows,new_PIT_measurements=True,production_replacements=0,all_component_records_passed=False,known_old_386_exception_failures_retained=True,RF_differences_not_waived_as_functional_proof=True,natural_frequency_estimate_from_directed_loads=False))
    print([(x['folder'],[round(t['cycles_saved'],2)for t in x['measurements']])for x in rows],flush=True)

if __name__=='__main__':main()
