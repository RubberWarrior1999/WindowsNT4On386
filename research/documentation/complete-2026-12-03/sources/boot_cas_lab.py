from cas_syscall_lab import *
from headless_boot_v14 import summary as base_summary
def summary(data):
    result=base_summary(data,OUT)
    if result.get('kernel_present'):
        from analyze_static_runtime_v14 import Capture
        c=Capture.__new__(Capture);c.data=data;c.base=int(result['kernel_base'],16)
        try:
            m=json.loads((OUT/'cas-study.json').read_text());b=c.read(c.base+m['kernel']['stats_rva'],192)
            values=struct.unpack('<48I',b)
            result['cas_lab']=dict(ud_calls=values[0],fast_calls=values[1],mm_calls=values[2],errors=values[3],
                log=[list(values[8+4*i:12+4*i]) for i in range(8)])
        except Exception as e:result['cas_lab_error']=str(e)
    return result
def main():
    engine=sys.argv.pop(1)
    if engine=='386':
        import boot_86box_private_v14 as b
        b.main(vm_dir=ROOT/('vm/cas-quiet-386' if QUIET else 'vm/cas-lab2-386'),summary_fn=summary)
    else:
        import headless_boot_v14 as b
        b.VM=ROOT/('vm/cas-quiet-native486' if QUIET else 'vm/cas-lab2-native486');b.summary=summary
        label=sys.argv[1];out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
        b.qemu(out,int(sys.argv[2]),disk_name='disk-cas-lab.img')
if __name__=='__main__':main()
