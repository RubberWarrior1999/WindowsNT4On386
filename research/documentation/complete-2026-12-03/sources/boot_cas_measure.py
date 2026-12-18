from measure_cas_v20 import *
import headless_boot_v14 as h
from verify_runtime_v17 import PresentCapture
def summary(data,version):
    folder=ROOT/('kernel-386-v'+version);r=h.summary(data,folder)
    if r.get('kernel_present'):
        c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(r['kernel_base'],16)
        try:
            ep=int(next(x['eprocess'] for x in r['processes'] if x['name']=='winlogon.exe'),16);cr3=c.val(ep+0x18)
            m=json.loads((BENCH/'benchmark.json').read_text());b=c.read(0x1000000+m['state_rva'],4096,cr3);v=struct.unpack('<1024I',b)
            records=[list(v[0x100//4+i*8:0x100//4+(i+1)*8]) for i in range(m['blocks'])]
            r['cas_measurement']=dict(version=version,marker=hex(v[0]),error=hex(v[1]),blocks_completed=v[2],lock_status=hex(v[3]),error_mask=v[4],
                iterations=v[5],repetitions=v[6],frequency_hz=v[0x90//4]+(v[0x94//4]<<32),records=records)
        except (ValueError,StopIteration) as e:r['measurement_pending']=str(e)
    return r
if __name__=='__main__':
    version,label,seconds=sys.argv[1:];assert version in ['19','20'];sys.argv=[sys.argv[0],label,seconds]
    import boot_86box_private_v14 as b
    b.main(vm_dir=ROOT/('vm/cas-measure'+version+'-386'),summary_fn=lambda data:summary(data,version),post_logon_seconds=0,first_capture_seconds=150)
