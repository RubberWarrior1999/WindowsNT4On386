"""Read-only marker polling to avoid whole-RAM capture during AddRef timing."""
from v51_common import *
import RF_matrix_v45 as original
import inspect
from verify_runtime_v17 import PresentCapture
import shutil

def setup(exe,folder,vm):
    launch=original.setup(exe,folder,vm)
    # -R is the existing emulator's resource search path. ROM files are read;
    # mutable machine NVR remains in the independent VM directory.
    launch.__globals__['ROMPATH']=PREV/'directdraw-s3-386-r1/vm/roms'
    if os.environ.get('NT4_V51_QUIET_CAPTURE')!='1':return launch
    scope=dict(launch.__globals__,PresentCapture=PresentCapture,struct=struct,shutil=shutil)
    source=inspect.getsource(original.cpu.p.helper.main)
    source=source.replace("exe=ROOT/'emulator52/86Box.exe'","exe=PRIVATE_EXE")
    source=source.replace("args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log')]","args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]")
    source=source.replace('result=None;logon_started=None','result=None;logon_started=None;phase_address=None;capture_audit=[];ready_attested=False')
    needle="base=candidates[0].BaseAddress;data=b''.join"
    replacement="""base=candidates[0].BaseAddress
            if shutil.disk_usage(ROOT).free<35_000_000_000:raise RuntimeError('Storage stop: continue low-storage analyses')
            if phase_address is not None:
                phase=list(struct.unpack('<4I',probe.read(info.hProcess,base+phase_address,16)))
                assert phase[0]==0x51aab001,('Pinned phase page changed',phase)
                capture_audit.append(dict(seconds=(round+1)*10,marker=phase,read_bytes=16,full_RAM_capture=phase[1]==2))
                if phase[1]!=2:continue
            data=b''.join"""
    assert needle in source;source=source.replace(needle,replacement)
    needle='result=summarize(data);names='
    replacement="""result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)
            phase=result.get('V43',[0]*24)[20:24]
            capture_audit.append(dict(seconds=(round+1)*10,marker=phase,read_bytes=32<<20,full_RAM_capture=True))
            if len(phase)==4 and phase[0]==0x51aab001:
                if phase[1]==1 and phase_address is None:
                    cap=PresentCapture.__new__(PresentCapture);cap.data=data;cap.base=int(result['kernel_base'],16)
                    process=next(p for p in result['processes']if p['name'].lower()=='winlogon.exe')
                    cr3=cap.val(int(process['eprocess'],16)+0x18);phase_address=cap.physical(0x69000050,cr3)
                    post=list(struct.unpack('<4I',probe.read(info.hProcess,base+phase_address,16)))
                    assert post[0]==0x51aab001 and post[1]==1,('First READY capture overlapped benchmark',post)
                    ready_attested=True
                elif phase[1]in[2,3] and not ready_attested:raise RuntimeError('Missed READY; capture-free timing not attested')
            names="""
    assert needle in source;source=source.replace(needle,replacement)
    source=source.replace("(out/'result.json').write_text(json.dumps(result,indent=2)+'\\n');print(json.dumps(result,indent=2),flush=True)","result.update(quiet_capture_ready_attested=ready_attested,quiet_capture_audit=capture_audit,quiet_phase_physical=phase_address);(out/'result.json').write_text(json.dumps(result,indent=2)+'\\n');print(json.dumps(result,indent=2),flush=True)")
    source=source.replace("(out/'guest-ram.bin').write_bytes(data);result=summarize(data)","(out/'guest-ram.bin').write_bytes(data);result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)")
    put(folder/'quiet-capture-runner.py',source.encode())
    exec(compile(source,'<v51 capture exclusion>','exec'),scope)
    return scope['main']
