from cas_guest_v20 import *
import sys
import headless_boot_v14 as h
from verify_runtime_v17 import PresentCapture
def summary(data,mode):
    folder=BASE if mode=='reference' else OUT;result=h_summary(data,folder)
    if result.get('kernel_present') and mode!='final':
        c=PresentCapture.__new__(PresentCapture);c.data=data;c.base=int(result['kernel_base'],16)
        try:
            ep=int(next(x['eprocess'] for x in result['processes'] if x['name']=='winlogon.exe'),16);cr3=c.val(ep+0x18)
            m=json.loads((BENCH/'guest-tests.json').read_text());b=c.read(0x1000000+m['state_rva'],8192,cr3)
            v=struct.unpack('<2048I',b);records=[]
            for i in range(m['exception_records']):
                at=m['record_offset']+i*m['record_stride'];e=struct.unpack_from('<20I',b,at);ctx=struct.unpack_from('<51I',b,at+80)
                records.append(dict(code=hex(e[0]),flags=hex(e[1]),exception_address=hex(e[3]),parameters=[hex(x) for x in e[5:5+min(e[4],15)]],
                    context={k:hex(ctx[off//4]) for k,off in dict(flags=0,gs=0x8c,fs=0x90,es=0x94,ds=0x98,edi=0x9c,esi=0xa0,ebx=0xa4,edx=0xa8,ecx=0xac,eax=0xb0,ebp=0xb4,eip=0xb8,cs=0xbc,eflags=0xc0,esp=0xc4,ss=0xc8).items()}))
            result['cas_tests']=dict(marker=hex(v[0]),setup_error=hex(v[1]),fault_cases=v[2],unexpected_return_mask=v[3],lock_status=hex(v[10]),
                allocation=hex(v[12]),cow_values=[hex(x) for x in v[0x100//4:0x130//4]],
                thread_replacement=[hex(x) for x in v[0x140//4:0x168//4]],exceptions=records)
        except (ValueError,StopIteration) as e:result['cas_tests_pending']=str(e)
    return result
h_summary=h.summary
if __name__=='__main__':
    engine,mode,vm,label,seconds=sys.argv[1:];sys.argv=[sys.argv[0],label,seconds]
    if engine=='386':
        import boot_86box_private_v14 as b
        b.main(vm_dir=ROOT/'vm'/vm,summary_fn=lambda data:summary(data,mode))
    else:
        out=ROOT/'reports'/label;assert not out.exists();out.mkdir();h.VM=ROOT/'vm'/vm;h.summary=lambda data:summary(data,mode);h.qemu(out,int(seconds),disk_name='disk-cas-lab.img')
