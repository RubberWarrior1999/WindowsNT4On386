from v49_common import *
import build_workload_v34 as builder,subprocess,ctypes
def main():
    lab=OUT/'representative-lab-r2';lab.mkdir(parents=True,exist_ok=True);env=dict(os.environ,PATH=str(builder.BIN)+';'+os.environ.get('PATH',''));ctypes.windll.kernel32.SetErrorMode(3)
    def run(args,name):
        r=subprocess.run([str(x)for x in args],env=env,capture_output=True);put(lab/name,r.stdout+r.stderr);assert r.returncode==0,(name,r.stderr.decode(errors='replace'));return r.stdout.decode()
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables'];obj=lab/'work.obj';run([builder.BIN/'gcc.exe']+flags+['-c',ROOT/'representative_v49.c','-o',obj],'compile.txt');symbols=[l.split()[-1]for l in run([builder.BIN/'nm.exe','-u',obj],'undefined.txt').splitlines()];assert all(s.startswith('__imp__')for s in symbols),symbols;names={s[7:]for s in symbols};remaining=set(names);libs=[];used={}
    for module in ['kernel32.dll','gdi32.dll','user32.dll','comctl32.dll','comdlg32.dll']:
        p=REF/'sources'/module
        if not p.exists():p=REF/'consumer-images'/module
        exports={e.name.decode()for e in pe(p.read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name};matched=sorted(n for n in remaining if n.split('@')[0]in exports);remaining.difference_update(matched);definition=lab/(module+'.def');put(definition,('LIBRARY '+module+'\nEXPORTS\n'+'\n'.join(matched)+'\n').encode());lib=lab/(module+'.a');run([builder.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D',module],module+'-link.txt');libs.append(lib);used[module]=matched
    assert not remaining,remaining
    exe=lab/'U43LAB.EXE';run([builder.BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_entry@0','-Wl,--subsystem,windows','-Wl,--image-base,0x61000000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj]+libs+['-o',exe],'link.txt')
    for name in ['NT4PERF.DLL','workload.json','C44CSR.DLL']:put(lab/name,(REF/'component-lab-r3'/name).read_bytes())
    put(lab/'U40LOAD.EXE',exe.read_bytes());emit('representative-contract.json',dict(exe_sha256=sha(exe),source_sha256=sha(ROOT/'representative_v49.c'),imports_verified_against_NT4_exports=used,workloads=['common-control text and resizing','PolyTextOutA 1..16 strings','ChooseColorA RGB interactions and automatic cancel','DirectDraw software 24bpp surface blits and pixel verification'],unsupported_DDraw_recorded_not_certified=True,private_guest_only=True,performance_reference=False))
    print('v49 representative private workloads built',flush=True)
if __name__=='__main__':main()
