"""Private normal-logon probe. Never edits the source VM or host accounts."""
from v44_common import *
import build_workload_v34 as compiler,subprocess

def main():
    contract=OUT/'session-lab-r4-contract.json'
    if contract.exists():
        value=read(contract);assert all(sha(OUT/'session-lab-r4'/n)==h for n,h in value['files'].items());assert (OUT/'session-lab-r4/source.c').read_bytes()==(ROOT/'session_probe_v44.c').read_bytes();return
    lab=OUT/'session-lab-r4';lab.mkdir(exist_ok=True)
    flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables']
    env=dict(os.environ,PATH=str(compiler.BIN)+';'+os.environ.get('PATH',''))
    def run(args,name):
        r=subprocess.run([str(x)for x in args],env=env,capture_output=True);put(lab/name,r.stdout+r.stderr);assert r.returncode==0,(name,r.stderr.decode(errors='replace'));return r.stdout.decode()
    exports={name:{e.name.decode()for e in pe((OUT/'sources'/name.lower()).read_bytes()).DIRECTORY_ENTRY_EXPORT.symbols if e.name}for name in ['KERNEL32.DLL','USER32.DLL','GDI32.DLL']}
    for exe,extra in [('U43LAB.EXE',[]),('DESK44.EXE',['-DDESKTOP44'])]:
        obj=lab/(exe+'.obj');run([compiler.BIN/'gcc.exe']+flags+extra+['-c',ROOT/'session_probe_v44.c','-o',obj],exe+'-compile.txt')
        undefined=run([compiler.BIN/'nm.exe','-u',obj],exe+'-undefined.txt');symbols=[line.split()[-1]for line in undefined.splitlines()];assert all(s.startswith('__imp__')for s in symbols),symbols
        libraries=[]
        for module,names in exports.items():
            imports=[s[7:]for s in symbols if s[7:].split('@')[0]in names]
            if not imports:continue
            definition=lab/(exe+'-'+module+'.def');put(definition,('LIBRARY '+module+'\nEXPORTS\n'+'\n'.join(imports)+'\n').encode())
            lib=lab/(exe+'-'+module+'.a');run([compiler.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D',module],exe+'-'+module+'-dlltool.txt');libraries.append(lib)
        assert all(any(s[7:].split('@')[0]in names for names in exports.values())for s in symbols),symbols
        run([compiler.BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_entry@0','-Wl,--subsystem,windows','-Wl,--image-base,0x61000000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj]+libraries+['-o',lab/exe],exe+'-link.txt')
    for name in ['NT4PERF.DLL','workload.json','C44CSR.DLL']:put(lab/name,(OUT/'component-lab-r3'/name).read_bytes())
    put(lab/'source.c',(ROOT/'session_probe_v44.c').read_bytes())
    emit('session-lab-r4-contract.json',dict(files={n:sha(lab/n)for n in ['U43LAB.EXE','DESK44.EXE','NT4PERF.DLL']},normal_GINA_logon_requested=True,account='V44Lab',standard_user=True,private_copy_only=True,existing_credentials_read=False,desktop_test_guest_ms=300000,full_VB_application_certification=False,boot_nonce_prevents_stale_journal=True,userinit_preserved_with_additional_probe=True))

if __name__=='__main__':main()
