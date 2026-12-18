"""Final resident-code regression and separate native-vs-helper fault evidence."""
from kernel_cas_v20 import *
from verify_runtime_v17 import PresentCapture
def guests():
    ref=json.loads((ROOT/'reports/v20-reference486-final-seh/result.json').read_text())['cas_tests'];rows=[]
    expected=['0x0','0x11223344','0x7','0x9','0x7','0x7','0x7','0x12345678','0x89abcdef','0x12345678','0x12345678','0x12345678']
    for label in ['v20-386-thread-final','v20-native486-seh-thread']:
        s=json.loads((ROOT/'reports'/label/'result.json').read_text());v=s['cas_tests']
        assert s['invisible'] and s['bugcheck']==['0x0']*5
        assert v['marker']=='0x20ca600d' and v['setup_error']=='0x0' and v['fault_cases']==10 and v['unexpected_return_mask']==0 and v['lock_status']=='0x0'
        assert v['cow_values']==expected
        assert v['exceptions']==ref['exceptions'],label
        t=v['thread_replacement'];assert t[0]=='0x22222222' and t[1]=='0x11111111' and t[6:]==['0x22222222','0x22222222','0x0','0x0']
        rows.append(dict(label=label,matched_native_exception_records_and_captured_contexts=10,real_cow_success_failure_cross_page=True,
            guard_page_and_repair_continue=True,real_second_thread_replacement_preserved=True,bugcheck=s['bugcheck']))
    r=dict(passed=True,version='v20',guests=rows,limits='Native AV/guard contexts compared against original 486 export; injected memory-manager I/O statuses are unit-tested, not forced through a damaged physical device.')
    (OUT/'guest-validation.json').write_text(json.dumps(r,indent=2)+'\n');print('Guest SEH/COW/thread validation passed',rows)
def runtime(label):
    source=(ROOT/'verify_runtime_v18.py').read_text().replace("OUT=ROOT/'kernel-386-v18'","OUT=ROOT/'kernel-386-v20'").replace("version='v18'","version='v20'")
    sys.argv=[sys.argv[0],label];exec(compile(source,'verify_runtime_v18.py (v20 preserved-code checks)','exec'),{'__file__':str(ROOT/'verify_runtime_v18.py'),'__name__':'__main__'})
    c=PresentCapture(label,OUT);m=json.loads((OUT/'cas.json').read_text());family=c.read(0xffdff138,1)[0];p=c.pe;k=m['kernel'];exact=0
    for at,n in [(0x588bc,6),(0x1c680,6),(k['handler_rva'],k['handler_size']),(k['gate_rva'],k['gate_size']),(k['rf_fix_rva'],k['rf_fix_size'])]:
        assert c.read(c.base+at,n)==p.get_data(at,n),(label,hex(at));exact+=1
    assert c.read(c.base+k['original_ud_hook_rva'],6)==pefile.PE(str(BASE/'ntoskrnl.exe')).get_data(k['original_ud_hook_rva'],6)
    kp=pefile.PE(str(OUT/'user/kernel32.dll'));u=m['user'];user=[]
    for proc in c.summary['processes']:
        if proc['name'] not in ['winlogon.exe','services.exe','lsass.exe']:continue
        cr3=c.val(int(proc['eprocess'],16)+0x18);nexact=0;absent=[]
        for at,n in [(0x514c,8),(0x5154,11),(u['entry_rva'],u['entry_size']),(u['native_gateway_rva'],13)]:
            try:got=c.read(0x77f00000+at,n,cr3)
            except ValueError:absent.append(hex(at));continue
            assert got==kp.get_data(at,n),(label,proc['name'],hex(at));nexact+=1
        try:cache=c.read(0x77f00000+u['cache_rva'],1,cr3)[0]
        except ValueError:cache=None
        assert cache in [None,0,1 if family==3 else 2]
        user.append(dict(process=proc['name'],exact_ranges=nexact,nonresident_ranges=absent,cache=cache))
    assert sum(x['exact_ranges'] for x in user)>=4
    path=c.folder/'static-runtime-integrity.json';r=json.loads(path.read_text());r.update(version='v20',cas_kernel_exact_ranges=exact,
        cas_user=user,cas_cpu_admission=c.read(c.base+k['stats_rva']+16,1)[0],user_ud_hook_unchanged=True)
    assert r['cas_cpu_admission']==(1 if family==3 else 0)
    path.write_text(json.dumps(r,indent=2)+'\n');print('Final CAS runtime verified',label,family,user)
if __name__=='__main__':
    if len(sys.argv)==1:guests()
    else:runtime(sys.argv[1])
