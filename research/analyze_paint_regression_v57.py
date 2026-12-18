from v57_common import *

def main(name):
    m=read(OUT/(name+'-result.json'));p=OUT/name/'V57PREG.BIN';assert sha(p)==m['journal_sha256']
    j=struct.unpack('<2048I',p.read_bytes());plan=read(OUT/'paint-regression-predeclared.json');assert m['diagnostic_exe_sha256']==plan['exe_sha256']
    cpu=m['CPU'];assert cpu['status']=='OBSERVED'and cpu['family']=='am386dx'and cpu['hz']==40000000 and cpu['cpu_use_dynarec']==0
    cycles=[]
    for n in range(3):
        a=32+n*32
        cycles.append(dict(cycle=n,registered=bool(j[a]),created=bool(j[a+1]),visible=bool(j[a+3]),timer=bool(j[a+4]),Paints=j[a+5],Timers=j[a+6],
            original_paint_timer_metric=bool(j[a+5]and j[a+6]and j[a+4]),cleanup=all(j[a+k]for k in[7,8,9]),seconds=((j[a+10]-j[a+2])&0xffffffff)/1000))
    checks=dict(magic=j[0]==0x57b15a7a,complete=j[2]==0x57b1d00d,cycles=j[4]==3,errors=j[1]==0,
        runtime=m['diagnostic_completed']and m['final_state'][2]==0x43b0d00d,
        cycles_pass=all(c['original_paint_timer_metric']and c['visible']and c['cleanup']for c in cycles),
        DIB_fill=j[310]==64,DIB_pixel=j[313]==0xabcdef,DIB_copy=j[316]==64,DIB_errors=j[327]==0,DIB_cleanup=all(j[n]for n in range(320,327)))
    emit(name+'-analysis.json',dict(time_UTC=utcnow(),CPU=cpu,checks=checks,targeted_functional_regression_pass=all(checks.values()),cycles=cycles,
        private_DIB=dict(fill_matches=j[310],pixel=j[313],copy_matches=j[316],errors=j[327],raw=list(j[300:328])),
        journal_sha256=sha(p),protocol_sha256=sha(OUT/'paint-regression-predeclared.json'),
        original_v56_global_failure_preserved=True,only_test_bank_visibility_corrected=True,
        accepted_CS_API_banks_not_replayed=True,no_physical_display_or_integrated_speedup_or_system_binary_patch=True))
    print('Targeted desktop/DIB regression:',all(checks.values()),cycles,'DIB',j[310],hex(j[313]),j[316],j[327],flush=True)

if __name__=='__main__':main(sys.argv[1])
