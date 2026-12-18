"""Standalone component fault harness; no live CSRSS image is modified."""
from v44_common import *
import build_workload_v34 as builder,subprocess,ctypes

def main():
    contract=OUT/'component-lab-r3-contract.json'
    if contract.exists():
        value=read(contract);assert sha(OUT/'component-lab-r3/U43LAB.EXE')==value['executable_sha256'] and sha(OUT/'component-lab-r3/C44CSR.DLL')==value['fixture_sha256'];return
    lab=OUT/'component-lab-r3';lab.mkdir(exist_ok=True);env=dict(os.environ);env['PATH']=str(builder.BIN)+';'+env.get('PATH','');ctypes.windll.kernel32.SetErrorMode(3)
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables']
    def run(args,name):
        r=subprocess.run([str(a)for a in args],env=env,capture_output=True);put(lab/name,r.stdout+r.stderr);assert r.returncode==0,(name,r.stderr.decode(errors='replace'));return r.stdout.decode()
    raw=(OUT/'sources/csrsrv.dll').read_bytes();p=pe(raw);fixture=bytearray(raw);struct.pack_into('<I',fixture,p.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'),0);struct.pack_into('<I',fixture,p.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),0)
    q=pe(fixture);struct.pack_into('<I',fixture,q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum'),q.generate_checksum());put(lab/'C44CSR.DLL',bytes(fixture))
    obj=lab/'component.obj';run([builder.BIN/'gcc.exe']+flags+['-c',ROOT/'component_atomic_v44_r3.c','-o',obj],'compile.txt')
    undefined=run([builder.BIN/'nm.exe','-u',obj],'undefined.txt');symbols=[line.split()[-1]for line in undefined.splitlines()];assert all(s.startswith('__imp__')for s in symbols),symbols
    names=[s[7:]for s in symbols];exports={e.name.decode()for e in pe((OUT/'sources/kernel32.dll').read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(s.split('@')[0]in exports for s in names)
    definition=lab/'kernel32.def';put(definition,('LIBRARY KERNEL32.DLL\nEXPORTS\n'+'\n'.join(names)+'\n').encode());lib=lab/'kernel32.a';run([builder.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D','KERNEL32.DLL'],'dlltool.txt')
    exe=lab/'U43LAB.EXE';run([builder.BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_entry@0','-Wl,--subsystem,windows','-Wl,--image-base,0x61000000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj,lib,'-o',exe],'link.txt')
    # The existing parent only supplies bounded GDI/NTFS/Win32/NTVDM work and
    # process isolation. It is copied byte-for-byte; its evidence is not inherited.
    for name in ['NT4PERF.DLL','workload.json']:put(lab/name,(ROOT/'superopt-v43/workload-lab-r5'/name).read_bytes())
    emit('component-lab-r3-contract.json',dict(executable_sha256=sha(exe),fixture_sha256=sha(lab/'C44CSR.DLL'),original_CSRSRV_sha256=sha(OUT/'sources/csrsrv.dll'),fixture_entry_disabled=True,
       source_windows=[0x2179,0x21c6,0x21da],fixtures_not_the_live_CSRSS_module=True,exception_stop='INT3 at window+5, private process SEH records context and returns to owned stub',
       trials=60,scenarios=['RW 42','RW signed maximum','RW all ones','read-only abort','read-only repair','noaccess repair','guard repair','copy-on-write view','demand zero','cross-page denied (outside aligned CSR global contract)'],
       code_observers_and_full_CSRSS_function_contract=False,global_integration=False,Interlocked_prototype='CAS-loop via existing public CAS bridge, normal resident-RW contract only; no kernel or KERNEL32 export patch',runtime_CPU_selection='one GetSystemInfo selection, native routes retained for 486+',prototype_source_sha256=sha(ROOT/'interlocked_user_v44_r3.h')))
    print('V44 component harness and isolated original-PC fixture built',flush=True)

if __name__=='__main__':main()
