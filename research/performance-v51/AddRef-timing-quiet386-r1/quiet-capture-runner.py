def main(vm_dir=None,summary_fn=None,post_logon_seconds=90,first_capture_seconds=0,stop_when=None,cpu_label='Am386DX40'):
    summarize=summary_fn or summary
    label=sys.argv[1] if len(sys.argv)>1 else 'v14-private386-boot1';seconds=int(sys.argv[2]) if len(sys.argv)>2 else 120
    assert label.replace('-','').isalnum();out=ROOT/'reports'/label;assert not out.exists();out.mkdir()
    user=C.WinDLL('user32',use_last_error=True);kernel=C.WinDLL('kernel32',use_last_error=True)
    user.CreateDesktopW.argtypes=[W.LPCWSTR,W.LPCWSTR,C.c_void_p,W.DWORD,W.DWORD,C.c_void_p];user.CreateDesktopW.restype=W.HANDLE
    user.CloseDesktop.argtypes=[W.HANDLE];user.CloseDesktop.restype=W.BOOL
    desktop_name='Nt4V14Test'+uuid.uuid4().hex
    desktop=user.CreateDesktopW(desktop_name,None,None,0,0x87,None)
    if not desktop:
        result={'engine':'86Box','invisible':True,'started':False,'reason':'Private test desktop unavailable','winerror':C.get_last_error()}
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True);return
    kernel.CreateProcessW.argtypes=[W.LPCWSTR,W.LPWSTR,C.c_void_p,C.c_void_p,W.BOOL,W.DWORD,C.c_void_p,W.LPCWSTR,C.POINTER(STARTUPINFO),C.POINTER(PROCESSINFO)]
    kernel.CreateProcessW.restype=W.BOOL
    kernel.WaitForSingleObject.argtypes=[W.HANDLE,W.DWORD];kernel.WaitForSingleObject.restype=W.DWORD
    kernel.TerminateProcess.argtypes=[W.HANDLE,W.UINT];kernel.TerminateProcess.restype=W.BOOL
    kernel.CloseHandle.argtypes=[W.HANDLE];kernel.CloseHandle.restype=W.BOOL
    exe=PRIVATE_EXE;vm=vm_dir or ROOT/'vm/static-v14-386'
    args=[str(exe),'-P',str(vm),'-L',str(out/'86box.log'),'-R',str(ROMPATH)]
    command=C.create_unicode_buffer(subprocess.list2cmdline(args));startup=STARTUPINFO();startup.cb=C.sizeof(startup)
    startup.lpDesktop='winsta0\\'+desktop_name;startup.dwFlags=1;startup.wShowWindow=0
    info=PROCESSINFO()
    try:
        if not kernel.CreateProcessW(str(exe),command,None,None,False,0x08000000,None,str(exe.parent),C.byref(startup),C.byref(info)):
            raise C.WinError(C.get_last_error())
        kernel.CloseHandle(info.hThread);print('Private invisible 86Box process',info.dwProcessId,flush=True)
        result=None;logon_started=None;phase_address=None;capture_audit=[];ready_attested=False
        for round in range(max(1,seconds//10)):
            if kernel.WaitForSingleObject(info.hProcess,10000)!=258:raise RuntimeError('Private emulator exited before capture')
            if (round+1)*10<first_capture_seconds:continue
            if (round+1)%3!=0:continue
            size=32<<20;candidates=[r for r in probe.regions(info.hProcess) if r.Type==0x20000 and r.Protect==4 and size<=r.RegionSize<=size+4096]
            assert len(candidates)==1,('No unique guest RAM allocation',[(hex(r.BaseAddress),r.RegionSize) for r in candidates])
            base=candidates[0].BaseAddress
            if shutil.disk_usage(ROOT).free<35_000_000_000:raise RuntimeError('Storage stop: continue low-storage analyses')
            if phase_address is not None:
                phase=list(struct.unpack('<4I',probe.read(info.hProcess,base+phase_address,16)))
                assert phase[0]==0x51aab001,('Pinned phase page changed',phase)
                capture_audit.append(dict(seconds=(round+1)*10,marker=phase,read_bytes=16,full_RAM_capture=phase[1]==2))
                if phase[1]!=2:continue
            data=b''.join(probe.read(info.hProcess,base+i,min(1<<20,size-i)) for i in range(0,size,1<<20))
            result=summarize(data);result['effective_cpu_model']=read_effective_cpu(info.hProcess,exe)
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
            names=[x['name'] for x in result.get('processes',[])]
            print('Invisible checkpoint',cpu_label,(round+1)*10,'seconds;',names,'bugcheck',result.get('bugcheck'),flush=True)
            (out/f'checkpoint-{(round+1)*10}.json').write_text(json.dumps(result,indent=2)+'\n')
            if result.get('bugcheck',["0x0"])[0]!='0x0':break
            if stop_when is not None and stop_when(result):break
            if all(name in names for name in ['csrss.exe','winlogon.exe','services.exe','lsass.exe']):
                if logon_started is None:logon_started=(round+1)*10
                if (round+1)*10-logon_started>=post_logon_seconds:break
        assert result is not None
        (out/'guest-ram.bin').write_bytes(data);result=summarize(data)
        result.update(engine='86Box 5.2',cpu=cpu_label,invisible=True,private_desktop_never_activated=True,
                      gui_input_used=False,host_screenshots_used=False,stopped_snapshot=False,pid=info.dwProcessId,
                      elapsed_seconds=(round+1)*10,logon_subsystem_started_at_seconds=logon_started,
                      first_capture_not_before_seconds=first_capture_seconds,
                      logon_subsystem_observed_seconds=0 if logon_started is None else (round+1)*10-logon_started)
        result.update(quiet_capture_ready_attested=ready_attested,quiet_capture_audit=capture_audit,quiet_phase_physical=phase_address);(out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result,indent=2),flush=True)
    except Exception as error:
        result={'engine':'86Box','invisible':True,'started':bool(info.hProcess),'error':str(error)}
        (out/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True);raise
    finally:
        if info.hProcess:
            if kernel.WaitForSingleObject(info.hProcess,0)==258:kernel.TerminateProcess(info.hProcess,0);kernel.WaitForSingleObject(info.hProcess,5000)
            kernel.CloseHandle(info.hProcess)
        user.CloseDesktop(desktop)
