from cas_fast_v20 import *
import sys
if __name__=='__main__':
    kind,label,seconds=sys.argv[1:];sys.argv=[sys.argv[0],label,seconds]
    if kind.startswith('seh'):
        import boot_cas_v20 as guest
        guest.OUT=STUDY
        summarize=lambda data:guest.summary(data,'candidate')
    else:
        import boot_cas_measure as meter
        if kind=='perf386':
            def summarize(data):
                # The meter uses kernel-386-v20 only for unchanged export
                # addresses/timestamp; explicitly verify the new fast bytes.
                result=meter.summary(data,'20')
                result['cas_variant']=kind
                if result.get('kernel_present'):
                    from verify_runtime_v17 import PresentCapture
                    c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(result['kernel_base'],16)
                    m=json.loads((STUDY/'cas.json').read_text());p=pefile.PE(str(STUDY/'ntoskrnl.exe'))
                    try:result['fast_gate_exact']=c.read(c.base+m['fast_rva'],m['fast_size'])==p.get_data(m['fast_rva'],m['fast_size'])
                    except ValueError:result['fast_gate_exact']=False
                return result
        else:summarize=lambda data:meter.summary(data,'20')
    vm=ROOT/('vm/cas-fast-'+kind)
    if kind=='seh486':
        import headless_boot_v14 as h
        out=ROOT/'reports'/label;assert not out.exists();out.mkdir();h.VM=vm;h.summary=summarize;h.qemu(out,int(seconds),disk_name='disk-cas-lab.img')
    else:
        import boot_86box_private_v14 as b
        b.main(vm_dir=vm,summary_fn=summarize,post_logon_seconds=30 if kind.startswith('seh') else 0,first_capture_seconds=0 if kind.startswith('seh') else 150)
