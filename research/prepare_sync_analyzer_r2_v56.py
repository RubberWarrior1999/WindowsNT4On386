from v56_common import *
s=(ROOT/'analyze_sync_profile_v56.py').read_text().replace('sync-profile-binding.json','sync-profile-binding-r2.json').replace('sync-profile-predeclared.json','sync-profile-predeclared-r2.json').replace('V56SYNC.BIN','V56S2.BIN')
s=s.replace('assert len(raw)==4096','assert len(raw)==8192').replace("struct.unpack('<1024I',raw)","struct.unpack('<2048I',raw)")
s=s.replace("(22,14,15)]","(22,14,15),(23,18,19)]")
needle="    byid={r['id']:r for r in read(target_path)['targets']};aggregate=read(folder/'route-aggregates.json')"
extra='''    raw_cases=[]
    def arithmetic(a,b,subtract=False):
        result=((a-b)if subtract else(a+b))&0xffffffff
        sa=a if a<0x80000000 else a-0x100000000;sb=b if b<0x80000000 else b-0x100000000
        signed=sa-sb if subtract else sa+sb
        return (int(a<b)if subtract else int(a+b>0xffffffff))|(4 if(result&255).bit_count()%2==0 else 0)|(16 if((a&15)<(b&15)if subtract else(a&15)+(b&15)>15)else 0)|(64 if result==0 else 0)|(128 if result>>31 else 0)|(2048 if not-0x80000000<=signed<=0x7fffffff else 0)
    checks['raw_cases_complete']=j[9]==80 and j[21]!=0
    for index in range(80):
        r=list(j[256+index*16:272+index*16]);kind,old,desired,comparand,after,saved=r[:6];out=r[6:15]
        wanted=(old+1)&0xffffffff if kind==0 else(old-1)&0xffffffff if kind==1 else(old+desired)&0xffffffff if kind==2 else(desired if comparand==old else old)if kind==3 else desired
        returned=wanted if kind<2 else old
        normal=dict(complete=r[15]==0x56a00000+index,kind=kind==index//16,memory=after==wanted,return_value=out[7]==returned,
            balanced_ESP=out[3]+4==saved,callee_saved=out[0:3]==[0x778899aa,0x66778899,0x55667788]and out[4]==0x44556677)
        expected_flags=arithmetic(old,1)if kind==0 else arithmetic(old,1,True)^1 if kind==1 else arithmetic(old,desired)if kind==2 else arithmetic(comparand,old,True)if kind==3 else 0x44
        source_match=(out[8]&0x8d5)==expected_flags
        classic_regs=(out[6]==j[21]and out[5]==0x33445566)if kind<3 else None
        raw_cases.append(dict(index=index,kind=kind,input_old=old,desired=desired,comparand=comparand,memory_after=after,
            raw_snapshot=out,actual_return_ESP=out[3]+4,checks=normal,source_arithmetic_FLAGS=expected_flags,
            matches_source_arithmetic_FLAGS=source_match,matches_original_scalar_ECX_EDX=classic_regs,
            adapted_CAS_XCHG_original_ISA_flags_not_assumed_a_closed_reference_contract=kind>=3))
    checks['all_raw_API_functional_checks']=all(all(r['checks'].values())for r in raw_cases)
    checks['unchanged_scalar_XADD_architectural_outputs']=all(r['matches_source_arithmetic_FLAGS']and r['matches_original_scalar_ECX_EDX']for r in raw_cases if r['kind']<3)
'''
assert needle in s;s=s.replace(needle,extra+needle)
s=s.replace('fresh_cases=fresh,paint_count=', 'fresh_cases=fresh,raw_API_cases=raw_cases,raw_capture_qualifier_sha256=sha(OUT/\'sync-profile/raw-capture-byte-qualification-r2.json\'),paint_count=')
put(ROOT/'analyze_sync_profile_r2_v56.py',s.encode())
print('Preferred sync profile analyzer r2 prepared:80 raw cases, scalar carry fidelity separated from adapted CAS/XCHG original-ISA comparisons')
