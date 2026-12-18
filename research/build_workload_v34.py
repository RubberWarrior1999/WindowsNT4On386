"""Build an i386/NT4-only freestanding diagnostic DLL with actual import names."""
from superopt_v34 import *
import subprocess,os,ctypes
from inspect_installed_boot import FAT16
BIN=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin';LAB=DEST/'workload-lab'
def main(directed=False):
    LAB.mkdir(exist_ok=True);env=dict(os.environ);env['PATH']=str(BIN)+';'+env.get('PATH','');ctypes.windll.kernel32.SetErrorMode(3)
    def run(args,name):
        p=subprocess.run([str(x) for x in args],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);(LAB/name).write_bytes(p.stdout);assert p.returncode==0,(args,p.stdout.decode(errors='replace'));return p.stdout.decode()
    gcc=BIN/'gcc.exe';dlltool=BIN/'dlltool.exe';nm=BIN/'nm.exe';assert all(p.exists() for p in [gcc,dlltool,nm])
    obj=LAB/'workload.obj';flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables']
    if directed:
        placement=json.loads((DEST/'polytext-placement/placement.json').read_text());v=placement['variants'];header='\n'.join('#define '+name+' '+hex(item['entry_rva']) for name,item in zip(['P34_ORIGINAL_RVA','P34_COMPACT_RVA','P34_FUSED_RVA'],v))+'\n#define P34_MAX_FUNCTION_BYTES 247\n'+(ROOT/'poly_cases_v34.h').read_text()
        (LAB/'poly_cases_generated_v34.h').write_text(header);flags+=['-DNT4_POLY_DIRECTED','-I'+str(LAB)]
    run([gcc]+flags+['-c',ROOT/'workload_ntfs_v34.c','-o',obj],'compile.txt');undefined=run([nm,'-u',obj],'undefined.txt');symbols=[]
    for line in undefined.splitlines():
        sym=line.split()[-1];assert sym.startswith('__imp__'),('Unexpected CRT/helper dependency',sym);symbols.append(sym[len('__imp__'):])
    fs=FAT16(ROOT/'vm/arith-v23-maxperf30-r2-386/disk-cas-lab.img');available={};libraries=[];imports=[]
    for name in ['KERNEL32.DLL','GDI32.DLL','USER32.DLL']:
        raw=fs.content('/WINNT/SYSTEM32/'+name);p=pefile.PE(data=raw);names={e.name.decode() for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};available[name]=names
        relevant=[s for s in symbols if s.split('@')[0] in names];definition=LAB/(name+'.def');definition.write_text('LIBRARY '+name+'\nEXPORTS\n'+'\n'.join(relevant)+'\n')
        lib=LAB/(name+'.a');run([dlltool,'-m','i386','--as-flags=--32','-k','-d',definition,'-l',lib,'-D',name],name+'-dlltool.txt');libraries.append(lib);imports+=relevant
    fs.close();assert sorted(imports)==sorted(symbols),'Every import must exist in actual NT4 DLL exports'
    output=LAB/'NT4PERF.DLL'
    run([gcc]+flags+['-nostdlib','-shared','-Wl,--entry,_DllMain@12','-Wl,--image-base,0x68000000','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj]+libraries+['-o',output],'link.txt')
    p=pefile.PE(str(output));assert p.FILE_HEADER.Machine==0x14c and p.OPTIONAL_HEADER.MajorSubsystemVersion==4
    for lib in p.DIRECTORY_ENTRY_IMPORT:
        for s in lib.imports:assert s.name and s.name.decode() in available[lib.dll.decode().upper()]
    state=next(e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'Nt4PerfState')
    exported={e.name.decode():e.address for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
    meta=dict(sha256=core.sha(output.read_bytes()),state_rva=state,source_sha256=core.sha((ROOT/'workload_ntfs_v34.c').read_bytes()),compiler=str(gcc),i386_native_codegen=True,CRT_dependencies=False,
        NT4_imports_checked=True,secondary_only_guards=['PhysicalDrive2 exact 258048 sectors capacity with bounded overflow-safe CHS multiplication; NT4 translation allowed','Unique 0x3434544e disk signature, type7 partition, exact start and length','QueryDosDevice matches Harddisk2 Partition1','NT4PERF label required on already formatted NTFS'],
        workload=['NT4 FMIFS FormatEx on new secondary volume','32 write/flush/read/verify/rename/delete files of32768bytes','64 drawing/text/bitmap/ScrollDC/hidden-window ScrollWindowEx/MoveWindow rounds'],visible_windows=False,directed_polytext=directed,exports=exported)
    (LAB/'workload.json').write_text(json.dumps(meta,indent=2)+'\n');print('NT4 diagnostic DLL built, actual imports verified',flush=True)
if __name__=='__main__':main()
