"""Read actual CPU model globals from the owned invisible emulator, without writes."""
from selector_performance_v40 import *
import calibrate_selector_clock_v40 as c
import profile_superopt_v34 as p
import build_workload_v34 as builder
import ctypes as C,ctypes.wintypes as W,subprocess,inspect,os,math
LAB=OUT/'clock-calibration-direct-model'

class Reader:
    def __init__(self,exe):
        self.exe=Path(exe).resolve();self.sha=core.sha(self.exe.read_bytes());pe=pefile.PE(data=self.exe.read_bytes());assert pe.FILE_HEADER.Machine==0x8664;self.base=pe.OPTIONAL_HEADER.ImageBase
        nm=subprocess.run([str(builder.BIN/'nm.exe'),'--defined-only',str(self.exe)],capture_output=True,text=True,check=True)
        names={'cpu_s','cpu_f','cpu_multi','cpu_busspeed','cpu_effective'};self.symbols={}
        for line in nm.stdout.splitlines():
            fields=line.split()
            if len(fields)==3 and fields[-1] in names:self.symbols[fields[-1]]=int(fields[0],16)-self.base
        assert self.symbols.keys()==names
        header=ROOT.parent/'86box-eisa-master-local/source/src/cpu/cpu_table.h'
        source='#include <stdint.h>\n#include <stddef.h>\n#include "'+str(header).replace('\\','/')+'"\n_Static_assert(sizeof(void*)==8,"pointer");\n_Static_assert(offsetof(CPU,rspeed)==24,"rspeed");\n_Static_assert(offsetof(CPU,multi)==32,"multi");\n_Static_assert(offsetof(cpu_family_t,internal_name)==24,"family");\nint main(void){return 0;}\n'
        put(LAB/'cpu-layout-check.c',source.encode());obj=LAB/'cpu-layout-check.obj';env=dict(os.environ);env['PATH']=str(builder.BIN)+';'+env.get('PATH','')
        r=subprocess.run([str(builder.BIN/'gcc.exe'),'-c',str(LAB/'cpu-layout-check.c'),'-o',str(obj)],env=env,capture_output=True);put(LAB/'cpu-layout-check.log',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')
        atomic_json(LAB/'symbol-binding.json',dict(exe_sha256=self.sha,symbol_RVAs=self.symbols,CPU_header_sha256=core.sha(header.read_bytes()),ABI_layout_compiler_checked=True,read_only=True))
    def __call__(self,handle,exe):
        try:
            assert Path(exe).resolve()==self.exe
            ps=C.WinDLL('psapi',use_last_error=True);mods=(W.HMODULE*1024)();needed=W.DWORD();ps.EnumProcessModules.argtypes=[W.HANDLE,C.c_void_p,W.DWORD,C.POINTER(W.DWORD)];ps.GetModuleFileNameExW.argtypes=[W.HANDLE,W.HMODULE,W.LPWSTR,W.DWORD]
            assert ps.EnumProcessModules(handle,mods,C.sizeof(mods),C.byref(needed))
            module_base=None
            for module in mods[:needed.value//C.sizeof(W.HMODULE)]:
                name=C.create_unicode_buffer(2048);ps.GetModuleFileNameExW(handle,module,name,2048)
                if Path(name.value).resolve()==self.exe:module_base=int(module);break
            assert module_base is not None
            read=lambda at,n:p.helper.probe.read(handle,at,n)
            value=lambda name,fmt:struct.unpack(fmt,read(module_base+self.symbols[name],struct.calcsize(fmt)))[0]
            def string(at):return read(at,128).split(b'\0',1)[0].decode('ascii')
            def snapshot():
                cpu=value('cpu_s','<Q');family=value('cpu_f','<Q');assert cpu and family
                return dict(family=string(struct.unpack('<Q',read(family+24,8))[0]),CPU_name=string(struct.unpack('<Q',read(cpu,8))[0]),CPU_type=struct.unpack('<Q',read(cpu+8,8))[0],hz=struct.unpack('<I',read(cpu+24,4))[0],multiplier=struct.unpack('<d',read(cpu+32,8))[0],bus_hz=value('cpu_busspeed','<d'),integer_multiplier=value('cpu_multi','<i'),effective_table_index=value('cpu_effective','<i'))
            first=snapshot();second=snapshot();assert first==second
            return dict(status='OBSERVED',**first,exe_sha256=self.sha,module_base=module_base,two_consecutive_reads_agree=True,bus_read_directly_from_model=True,host_or_guest_memory_written=False)
        except Exception as error:return dict(status='UNKNOWN',error=repr(error),exe_sha256=self.sha)

def main():
    LAB.mkdir(exist_ok=True);reader=Reader(OUT/'observer/86Box.exe')
    def setup(vm,exe):
        os.environ['PATH']=str(p.APP)+';'+str(p.DEPS/'bin')+';'+os.environ.get('PATH','');os.environ['QT_QPA_PLATFORM_PLUGIN_PATH']=str(p.APP/'plugins/platforms');p.RUNTIME.mkdir(exist_ok=True);(p.RUNTIME/'reports').mkdir(exist_ok=True)
        rompath=vm/'roms' if (vm/'roms').exists() else ROOT/'superopt-v32/profile-runtime/emulator52/roms'
        ns=dict(p.helper.__dict__,ROOT=p.RUNTIME,PRIVATE_EXE=exe,ROMPATH=rompath,read_effective_cpu=reader)
        code=inspect.getsource(p.helper.main).replace("exe=ROOT/'emulator52/86Box.exe'","exe=PRIVATE_EXE").replace("args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log')]","args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]")
        assert code.count('result=summarize(data)')==2
        code=code.replace('result=summarize(data)',"result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)")
        exec(compile(code,'<read-only owned-emulator CPU qualification>','exec'),ns);return ns['main']
    p.setup=setup;scope=dict(c.__dict__,LAB=LAB);exec(compile(inspect.getsource(c.main),'<direct CPU/PIT calibration>','exec'),scope);scope['main']()
    result=json.loads((LAB/'result.json').read_text());rows=[]
    for row in result['rows']:
        requested=row['CPU'];actual=row['report']['effective_cpu_model'];assert actual['status']=='OBSERVED',actual
        assert actual['family']==requested['family'] and actual['hz']==requested['speed'] and actual['multiplier']==requested['multi'];assert math.isclose(actual['bus_hz'],requested['speed']/requested['multi'],rel_tol=1e-8)
        rows.append(dict(CPU=requested['name'],requested=requested,effective_model=actual,PIT_model_error_fraction=row['error_fraction'],config_before=row['config_before'],config_after=row['config_after']))
    atomic_json(OUT/'CPU-direct-model-qualification.json',dict(passed=True,rows=rows,actual_model_bus_not_inferred_from_config=True,physical_hardware_measurement=False));print('Five CPU / bus / multiplier model observations agree with PIT and configuration',flush=True)

if __name__=='__main__':main()
