from v43_common import *
import build_workload_v34 as builder,inspect,subprocess,ctypes
from inspect_installed_boot import FAT16

def main():
    lab=OUT/os.environ.get('V43_LAB','workload-lab-r5');assert not (lab/'NT4PERF.DLL').exists();lab.mkdir(exist_ok=True)
    source=(ROOT/'superopt-v37/workload-lab/workload_user_v36.c').read_text(encoding='utf-8')
    source=source.replace('static DWORD WINAPI worker(void*unused)',(ROOT/'workload_parent_v43.h').read_text(encoding='utf-8')+'\nstatic DWORD WINAPI worker(void*unused)')
    source=source.replace('(void)unused;Nt4PerfState[0]=','(void)unused;v43_init();v43_phase(1);Nt4PerfState[0]=')
    source=source.replace('Nt4PerfState[1]=3;','v43_phase(2);Nt4PerfState[1]=3;').replace('Nt4PerfState[1]=4;','v43_phase(3);Nt4PerfState[1]=4;')
    source=source.replace('if(!user36())','v43_phase(4);if(!user36())').replace('if(!text36())','v43_phase(5);if(!text36())')
    source=source.replace('    Nt4PerfState[0]=0x34e0d00d;','    if(!v43_run())return fail(90);\n    Nt4PerfState[0]=0x34e0d00d;')
    put(lab/'workload43.c',source.encode())
    scope=dict(builder.__dict__,LAB=lab);src=inspect.getsource(builder.main).replace("ROOT/'workload_ntfs_v34.c'","LAB/'workload43.c'");exec(compile(src,'<v43 private workload>','exec'),scope);scope['main']()
    env=dict(os.environ);env['PATH']=str(builder.BIN)+';'+env.get('PATH','');ctypes.windll.kernel32.SetErrorMode(3)
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables','-I'+str(lab)]
    def run(args,name):
        r=subprocess.run([str(a) for a in args],env=env,capture_output=True);put(lab/name,r.stdout+r.stderr);assert r.returncode==0,(name,r.stderr.decode(errors='replace'));return r.stdout.decode()
    fs=FAT16(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img');kernelraw=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL');fs.close();kp=fast_pe(kernelraw)
    gateway=read(ROOT/'kernel-386-v20/cas.json')['user']['native_gateway_rva'];tail=0x5140
    reference=fast_pe((ROOT/'kernel-386-v20/user/kernel32.dll').read_bytes());assert kp.get_data(gateway,13)==reference.get_data(gateway,13)
    assert kp.get_data(tail,11).hex()=='8b01900fb11175fac20800'
    generated=f'#define K43_CAS_GATEWAY {gateway}\n#define K43_EXCHANGE_TAIL {tail}\n'
    for name,at,n in [('cas',gateway,13),('exchange',tail,11)]:generated+='static const BYTE k43_'+name+'_bytes[]={'+','.join(str(x) for x in kp.get_data(at,n))+'};\n'
    put(lab/'v43_generated.h',generated.encode());put(lab/'original-route-contract.json',(json.dumps(dict(kernel32_sha256=hashlib.sha256(kernelraw).hexdigest(),gateway=gateway,exchange_tail=tail,handler_admission_unchanged=True,diagnostic_forced_noncanonical_route=True,generated_sha256=sha(lab/'v43_generated.h')),indent=2)+'\n').encode())
    obj=lab/'atomic.obj';run([builder.BIN/'gcc.exe']+flags+['-c',ROOT/'workload_atomic_v43.c','-o',obj],'app-compile.txt')
    undefined=run([builder.BIN/'nm.exe','-u',obj],'app-undefined.txt');symbols=[l.split()[-1] for l in undefined.splitlines()];assert all(s.startswith('__imp__') for s in symbols),symbols
    names=[s[7:] for s in symbols];fs=FAT16(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img');p=fast_pe(fs.content('/WINNT/SYSTEM32/KERNEL32.DLL'));fs.close()
    exports={e.name.decode() for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(s.split('@')[0] in exports for s in names)
    definition=lab/'app.def';put(definition,('LIBRARY KERNEL32.DLL\nEXPORTS\n'+'\n'.join(names)+'\n').encode());lib=lab/'app-kernel32.a';run([builder.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D','KERNEL32.DLL'],'app-dlltool.txt')
    exe=lab/'U43LAB.EXE';run([builder.BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_entry@0','-Wl,--subsystem,windows','-Wl,--image-base,0x61000000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj,lib,'-o',exe],'app-link.txt')
    emit(lab.name+'-contract.json',dict(app_sha256=sha(exe),dll_sha256=sha(lab/'NT4PERF.DLL'),mapping=0x69000000,phase_magic=0x43a0d00d,
       pairs=['current ExchangeAdd API UD vs inline ADD','identical ExchangeAdd API A/B control','original admitted CAS UD gateway vs existing CAS bridge','original admitted exchange UD tail vs XCHG','existing Exchange selector helper vs XCHG','register preparation vs immediate','empty call control vs ADD immediate','Increment API consumer UD vs exact-size ADD','Decrement API consumer UD vs exact-size DEC'],
       blocks_per_pair=16,order='ABBA repeated',operations_per_block=1024,all_benchmark_frequencies_are_diagnostic_not_OS_impact=True,
       VB_workload='Win32 harness invokes exact-image __vbaStrI4 stdcall(ret4), checks BSTR and frees it through OLEAUT32; not a newly compiled VB program',
       NHLOADER='existing VB5 executable launched for bounded observation; timeout/termination is not a functional pass',
       Explorer='explicit launch under diagnostic token on private guest desktop; not a certification of ordinary interactive logon',RAS_implementation=False))
    print('V43 workload and isolated atomic/VB app built',flush=True)

if __name__=='__main__':main()
