"""Read only the owned emulator, paused during a coherent RAM/counter snapshot."""
from v44_common import *
import ctypes as C,ctypes.wintypes as W,subprocess,re
from calibrate_observer_v44 import setup as unused
import runtime_selectors_v41 as runtime,inspect

class ProfilerReader:
    def __init__(self):
        self.exe=OUT/'observer-r2/86Box.exe';self.digest=sha(self.exe)
        binding=read(OUT/'clock-calibration-r2/symbol-binding.json');assert binding['exe_sha256']==self.digest
        text=subprocess.run([str(runtime.prof.DEPS/'bin/nm.exe'),'-an','--defined-only',str(self.exe)],capture_output=True,text=True,check=True).stdout
        self.image_base=pefile.PE(data=self.exe.read_bytes(),fast_load=True).OPTIONAL_HEADER.ImageBase
        symbols={}
        for line in text.splitlines():
            parts=line.split()
            if len(parts)==3:symbols.setdefault(parts[2],[]).append(int(parts[0],16)-self.image_base)
        self.groups=[];paths=sorted(symbols['p43_path'])
        for i,start in enumerate(paths):
            end=paths[i+1] if i+1<len(paths) else start+0x280000
            group={'p43_path':start}
            for key in ['p43_rows','p43_count','p43_overflow','p43_unreadable','p43_dispatches','p43_epoch']:
                found=[x for x in symbols[key] if start<=x<end];assert len(found)==1,(key,found);group[key]=found[0]
            self.groups.append(group)
        assert len(symbols['tsc'])==1;self.tsc=symbols['tsc'][0]
        self.current=symbols['nt4_ud43_current'][0]
        private_header=OUT/'observer-r2/nt4_profile_v32.h';header=private_header.read_text(encoding='utf-8');typedef=re.search(r'typedef struct \{uint32_t pc,dir,teb,cpl,kind,n,phase;.*?\} p43_row;',header).group(0)
        identity=re.search(r'typedef struct \{ uint32_t pe,vm,selector,.*?\} p44_identity;',header).group(0)
        src='#include <stdint.h>\n#include <stddef.h>\n'+identity+'\n'+typedef+'\n_Static_assert(sizeof(p43_row)==160,"size");\n_Static_assert(offsetof(p43_row,attempts)==40,"attempts");\n_Static_assert(offsetof(p43_row,pending)==96,"pending");\n_Static_assert(offsetof(p43_row,start)==104,"start");\n'
        lab=OUT/'live-reader-r2';put(lab/'layout.c',src.encode());env=dict(os.environ);env['PATH']=str(runtime.prof.DEPS/'bin')+';'+env.get('PATH','')
        if not (lab/'layout.obj').exists():
            result=subprocess.run([str(runtime.prof.DEPS/'bin/gcc.exe'),'-c',str(lab/'layout.c'),'-o',str(lab/'layout.obj')],env=env,capture_output=True);put(lab/'layout.log',result.stdout+result.stderr);assert result.returncode==0
        else:assert (lab/'layout.log').exists() and read(lab/'binding.json')['header_sha256']==sha(private_header)
        put(lab/'binding.json',(json.dumps(dict(exe_sha256=self.digest,header_sha256=sha(private_header),groups=self.groups,tsc=self.tsc,current=self.current,row_size=160,compiler_layout_checked=True),indent=2)+'\n').encode())
        self.cpu=runtime.Reader.__new__(runtime.Reader);self.cpu.exe=self.exe.resolve();self.cpu.sha=self.digest;self.cpu.symbols=binding['symbol_RVAs']
        self.nt=C.WinDLL('ntdll');self.nt.NtSuspendProcess.argtypes=[W.HANDLE];self.nt.NtSuspendProcess.restype=C.c_long;self.nt.NtResumeProcess.argtypes=[W.HANDLE];self.nt.NtResumeProcess.restype=C.c_long

    def capture(self,handle,exe,summarize):
        assert Path(exe).resolve()==self.exe.resolve();status=self.nt.NtSuspendProcess(handle);assert status==0,('owned-process snapshot pause failed',status)
        try:
            actual=self.cpu(handle,exe);assert actual['status']=='OBSERVED';base=actual['module_base']
            readmem=lambda at,n:runtime.prof.helper.probe.read(handle,at,n)
            size=32<<20;candidates=[r for r in runtime.prof.helper.probe.regions(handle) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096];assert len(candidates)==1
            ram_base=candidates[0].BaseAddress;data=b''.join(readmem(ram_base+i,min(1<<20,size-i)) for i in range(0,size,1<<20));result=summarize(data)
            tick=struct.unpack('<Q',readmem(base+self.tsc,8))[0];active=struct.unpack('<Q',readmem(base+self.current,8))[0];groups=[]
            for group in self.groups:
                count=struct.unpack('<I',readmem(base+group['p43_count'],4))[0];assert count<=8192
                path=readmem(base+group['p43_path'],2048).split(b'\0',1)[0].decode('utf-8',errors='replace');rows=[];unknown=[]
                raw=readmem(base+group['p43_rows'],count*160) if count else b''
                for n in range(count):
                    x=struct.unpack_from('<7I8s4x7Qi4xQ',raw,n*160)
                    if x[5]>8 or x[8]==0 or x[8]<x[9] or x[15] not in [0,1]:unknown.append(n);continue
                    rows.append(dict(pc=x[0],cr3=x[1],teb=x[2],cpl=x[3],kind=x[4],phase=x[6],bytes=x[7][:x[5]].hex(),attempts=x[8],UD=x[9],opcode_debit=x[10],user_returns=x[11],inclusive_return_ticks=x[12],first=x[13],last=x[14],pending=x[15],possible_inflight=(base+group['p43_rows']+n*160==active)))
                    ident=struct.unpack_from('<12I',raw,n*160+112);rows[-1].update(dict(zip(['PE','VM','CS_selector','KTHREAD','EPROCESS','PID','TID','process_birth_lo','process_birth_hi','thread_birth_lo','thread_birth_hi','identity_status'],ident)))
                counter=lambda key:struct.unpack('<Q',readmem(base+group[key],8))[0]
                groups.append(dict(engine=path.rsplit('.',2)[-2] if path else 'INACTIVE',path=path,dispatches=counter('p43_dispatches'),overflow=counter('p43_overflow'),unreadable=counter('p43_unreadable'),rows=rows,transient_rows_unknown=unknown))
            assert struct.unpack('<Q',readmem(base+self.tsc,8))[0]==tick
            result.update(effective_cpu_model=actual,profiler43_live=dict(model_tsc=tick,groups=groups,coherent_host_pause=True,guest_memory_written=False,possible_inflight_dispatch_explicit=True),snapshot_paused_owned_emulator=True)
            if hasattr(self,'additional_snapshot'):self.additional_snapshot(handle,base,result)
            return data,result
        finally:
            status=self.nt.NtResumeProcess(handle);assert status==0,('owned emulator resume failed',status)

def setup_windows(vm,folder,reader_factory=ProfilerReader):
    reader=reader_factory();exe=reader.exe;prof=runtime.prof
    os.environ['PATH']=str(prof.APP)+';'+str(prof.DEPS/'bin')+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(prof.APP/'plugins/platforms');(folder/'reports').mkdir(exist_ok=True)
    rompath=vm/'roms' if (vm/'roms').exists() else ROOT/'superopt-v32/profile-runtime/emulator52/roms'
    scope=dict(prof.helper.__dict__,ROOT=folder,PRIVATE_EXE=exe,ROMPATH=rompath,capture43=reader.capture)
    src=inspect.getsource(prof.helper.main).replace("exe=ROOT/'emulator52/86Box.exe'","exe=PRIVATE_EXE").replace("args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log')]","args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]")
    pattern=r"            size=32<<20;candidates=.*?            result=summarize\(data\)"
    src,count=re.subn(pattern,'            data,result=capture43(info.hProcess,exe,summarize)',src,flags=re.S);assert count==1
    src=src.replace("(out/'guest-ram.bin').write_bytes(data);result=summarize(data)","(out/'guest-ram.bin').write_bytes(data);result=dict(result)")
    src=src.replace('stopped_snapshot=False','stopped_snapshot=True')
    exec(compile(src,'<v43 coherent owned-emulator read-only snapshots>','exec'),scope);return scope['main']

if __name__=='__main__':print(ProfilerReader().digest)
