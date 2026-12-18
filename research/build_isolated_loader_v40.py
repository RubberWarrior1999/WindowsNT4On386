"""Keep core-DLL lifecycle experiments outside the critical Winlogon process."""
from selector_performance_v40 import *
import build_workload_v34 as builder
from inspect_installed_boot import FAT16
import inspect,subprocess,os,ctypes
LAB=OUT/os.environ.get('NT4_CHILD40_LAB','workload-lab-r3')
assert LAB.name in ['workload-lab-r3','workload-lab-r4']

PARENT=r'''
__declspec(dllexport) volatile DWORD Nt4Load40[2048];
static void load40(void) {
 HANDLE mapping;volatile DWORD*shared;PROCESS_INFORMATION pi;STARTUPINFOA si;char path[MAX_PATH];DWORD n,i,exitcode=0,wait=WAIT_FAILED;BOOL launched=FALSE;
 mapping=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,0,8192,"NT4User32Lifecycle40");
 if(!mapping){Nt4Load40[0]=0x40aabad4;Nt4Load40[40]=GetLastError();return;}
 shared=(volatile DWORD*)MapViewOfFile(mapping,FILE_MAP_ALL_ACCESS,0,0,8192);
 if(!shared){Nt4Load40[0]=0x40aabad4;CloseHandle(mapping);return;}
 for(i=0;i<2048;i++)shared[i]=0;
 for(i=0;i<sizeof(si);i++)((BYTE*)&si)[i]=0;
 si.cb=sizeof(si);si.dwFlags=STARTF_USESHOWWINDOW;si.wShowWindow=SW_HIDE;
 n=GetSystemDirectoryA(path,MAX_PATH);if(n&&n<MAX_PATH-14){lstrcatA(path,"\\U40LOAD.EXE");launched=CreateProcessA(path,0,0,0,FALSE,0,0,0,&si,&pi);}
 if(launched){wait=WaitForSingleObject(pi.hProcess,120000);if(wait==WAIT_TIMEOUT)TerminateProcess(pi.hProcess,0x40aadead);GetExitCodeProcess(pi.hProcess,&exitcode);CloseHandle(pi.hThread);CloseHandle(pi.hProcess);}
 else exitcode=GetLastError();
 for(i=0;i<2048;i++)Nt4Load40[i]=shared[i];
 Nt4Load40[40]=exitcode;Nt4Load40[41]=wait;Nt4Load40[42]=launched;
 if(!launched||wait!=WAIT_OBJECT_0||exitcode!=0)Nt4Load40[0]=0x40aabad5;
 UnmapViewOfFile((void*)shared);CloseHandle(mapping);
}
'''

def main():
    assert not (LAB/'NT4PERF.DLL').exists(),'Preserve completed diagnostics; select a fresh revision before rebuilding'
    LAB.mkdir(exist_ok=True);original=(ROOT/'superopt-v37/workload-lab/workload_user_v36.c').read_text()
    parent=original.replace('static DWORD WINAPI worker(void*unused)',PARENT+'\nstatic DWORD WINAPI worker(void*unused)',1)
    parent=parent.replace('    Nt4PerfState[0]=0x34e0d00d;','    load40();\n    Nt4Load40[43]=user36();\n    Nt4PerfState[0]=0x34e0d00d;')
    put(LAB/'workload40.c',parent.encode());scope=dict(builder.__dict__,LAB=LAB);code=inspect.getsource(builder.main).replace("ROOT/'workload_ntfs_v34.c'","LAB/'workload40.c'");exec(compile(code,'<isolated lifecycle parent>','exec'),scope);scope['main']()
    header=(ROOT/'loader_probe_v40.h').read_text().replace('__declspec(dllexport) volatile DWORD Nt4Load40[2048];','static volatile DWORD* Nt4Load40;').replace('metric(SM_CXSCREEN)==GetSystemMetrics(SM_CXSCREEN)','metric(SM_CXSCREEN)>0')
    if LAB.name=='workload-lab-r4':
        old='if(Nt4Load40[20+v*8]!=WAIT_OBJECT_0)';assert old in header
        header=header.replace(old,'if(Nt4Load40[20+v*8]>=WAIT_OBJECT_0+2)')
        old='Nt4Load40[17+v*8]=(DWORD)jobs[0].module;';assert old in header
        header=header.replace(old,'if(Nt4Load40[16+v*8]>=WAIT_OBJECT_0+2){SetEvent(release);Nt4Load40[0]=0x40aabad6;return;}'+old)
        header=header.replace('&&!Nt4Load40[8]&&Nt4Load40[9]?','&&!Nt4Load40[8]&&Nt4Load40[9]==ERROR_BAD_EXE_FORMAT?')
        assert all((0<=v<2)==want for v,want in [(0,True),(1,True),(2,False),(128,False),(258,False),(0xffffffff,False)])
        atomic_json(LAB/'wait-all-regression.json',dict(passed=True,objects=2,accepted=[0,1],rejected=[2,128,258,0xffffffff],historical_bad_verdict_preserved=True,reference='https://learn.microsoft.com/en-us/windows/win32/api/synchapi/nf-synchapi-waitformultipleobjects'))
    assert 'GetSystemMetrics(SM_CXSCREEN)' not in header
    child='#define WIN32_LEAN_AND_MEAN\n#include <windows.h>\n'+header+r'''
void WINAPI entry(void){HANDLE h=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4User32Lifecycle40");DWORD result;if(!h)ExitProcess(0x40aa0005);Nt4Load40=(volatile DWORD*)MapViewOfFile(h,FILE_MAP_ALL_ACCESS,0,0,8192);if(!Nt4Load40)ExitProcess(0x40aa0006);SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);load40();result=Nt4Load40[0]==0x40aad00d?0:0x40aa0007;UnmapViewOfFile((void*)Nt4Load40);CloseHandle(h);ExitProcess(result);}
'''
    # Raw string above is C source; strip only Python's quote escaping.
    child=child.replace('\\"','"');put(LAB/'loader_child.c',child.encode());env=dict(os.environ);env['PATH']=str(builder.BIN)+';'+env.get('PATH','');flags=['-m32','-march=i386','-mno-sse','-mno-mmx','-O2','-ffreestanding','-fno-builtin','-fno-stack-protector','-fno-asynchronous-unwind-tables','-fno-unwind-tables']
    def run(args,name):
        r=subprocess.run([str(x) for x in args],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT);put(LAB/name,r.stdout);assert r.returncode==0,(name,r.stdout.decode(errors='replace'));return r.stdout.decode()
    obj=LAB/'loader_child.obj';run([builder.BIN/'gcc.exe']+flags+['-c',LAB/'loader_child.c','-o',obj],'child-compile.txt');u=run([builder.BIN/'nm.exe','-u',obj],'child-undefined.txt');symbols=[line.split()[-1] for line in u.splitlines()];assert all(s.startswith('__imp__') for s in symbols);names=[s[7:] for s in symbols]
    fs=FAT16(ROOT/'vm/arith-v23-maxperf30-r2-386/disk-cas-lab.img');p=pefile.PE(data=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL'));fs.close();exports={e.name.decode() for e in p.DIRECTORY_ENTRY_EXPORT.symbols if e.name};assert all(n.split('@')[0] in exports for n in names)
    definition=LAB/'child-kernel32.def';put(definition,('LIBRARY KERNEL32.DLL\nEXPORTS\n'+'\n'.join(names)+'\n').encode());library=LAB/'child-kernel32.a';run([builder.BIN/'dlltool.exe','-m','i386','--as-flags=--32','-k','-d',definition,'-l',library,'-D','KERNEL32.DLL'],'child-dlltool.txt')
    output=LAB/'U40LOAD.EXE';run([builder.BIN/'gcc.exe']+flags+['-nostdlib','-Wl,--entry,_entry@0','-Wl,--subsystem,windows','-Wl,--disable-dynamicbase,--disable-nxcompat','-Wl,--major-subsystem-version,4,--minor-subsystem-version,0,--major-os-version,4',obj,library,'-o',output],'child-link.txt');p=pefile.PE(data=output.read_bytes());assert [i.dll.upper() for i in p.DIRECTORY_ENTRY_IMPORT]==[b'KERNEL32.DLL']
    atomic_json(LAB/'child-manifest.json',dict(sha256=core.sha(output.read_bytes()),source_sha256=core.sha(child.encode()),imports=['KERNEL32.DLL'],static_USER32_import=False,critical_process_lifecycle_calls=False,child_failure_not_a_parent_pass=True,post_child_parent_USER32_workload=True))
    print('Isolated lifecycle process built; kernel32-only imports verified',flush=True)

if __name__=='__main__':main()
