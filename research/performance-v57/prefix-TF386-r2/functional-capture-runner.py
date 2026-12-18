def main(vm_dir=None, summary_fn=None, post_logon_seconds=90, first_capture_seconds=0, stop_when=None, cpu_label='Am386DX40'):
    summarize = summary_fn or summary
    label = sys.argv[1] if len(sys.argv) > 1 else 'v14-private386-boot1'
    seconds = int(sys.argv[2]) if len(sys.argv) > 2 else 120
    assert label.replace('-', '').isalnum()
    out = ROOT / 'reports' / label
    assert not out.exists()
    out.mkdir()
    user = C.WinDLL('user32', use_last_error=True)
    kernel = C.WinDLL('kernel32', use_last_error=True)
    user.CreateDesktopW.argtypes = [W.LPCWSTR, W.LPCWSTR, C.c_void_p, W.DWORD, W.DWORD, C.c_void_p]
    user.CreateDesktopW.restype = W.HANDLE
    user.CloseDesktop.argtypes = [W.HANDLE]
    user.CloseDesktop.restype = W.BOOL
    desktop_name = 'Nt4V14Test' + uuid.uuid4().hex
    desktop = user.CreateDesktopW(desktop_name, None, None, 0, 135, None)
    if not desktop:
        result = {'engine': '86Box', 'invisible': True, 'started': False, 'reason': 'Private test desktop unavailable', 'winerror': C.get_last_error()}
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(result, flush=True)
        return
    kernel.CreateProcessW.argtypes = [W.LPCWSTR, W.LPWSTR, C.c_void_p, C.c_void_p, W.BOOL, W.DWORD, C.c_void_p, W.LPCWSTR, C.POINTER(STARTUPINFO), C.POINTER(PROCESSINFO)]
    kernel.CreateProcessW.restype = W.BOOL
    kernel.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
    kernel.WaitForSingleObject.restype = W.DWORD
    kernel.TerminateProcess.argtypes = [W.HANDLE, W.UINT]
    kernel.TerminateProcess.restype = W.BOOL
    kernel.CloseHandle.argtypes = [W.HANDLE]
    kernel.CloseHandle.restype = W.BOOL
    exe = PRIVATE_EXE
    vm = vm_dir or ROOT / 'vm/static-v14-386'
    args = [str(exe), '-P', str(vm), '-L', str(out / '86box.log'), '-R', str(ROMPATH)]
    command = C.create_unicode_buffer(subprocess.list2cmdline(args))
    startup = STARTUPINFO()
    startup.cb = C.sizeof(startup)
    startup.lpDesktop = 'winsta0\\' + desktop_name
    startup.dwFlags = 1
    startup.wShowWindow = 0
    info = PROCESSINFO()
    try:
        if not kernel.CreateProcessW(str(exe), command, None, None, False, 134217728, None, str(exe.parent), C.byref(startup), C.byref(info)):
            raise C.WinError(C.get_last_error())
        kernel.CloseHandle(info.hThread)
        print('Private invisible 86Box process', info.dwProcessId, flush=True)
        result = None
        logon_started = None
        for round in range(max(1, seconds // 10)):
            if kernel.WaitForSingleObject(info.hProcess, 10000) != 258:
                raise RuntimeError('Private emulator exited before capture')
            if (round + 1) * 10 < first_capture_seconds:
                continue
            if (round + 1) % 3 != 0:
                continue
            size = 32 << 20
            candidates = [r for r in probe.regions(info.hProcess) if r.Type == 131072 and r.Protect == 4 and (size <= r.RegionSize <= size + 4096)]
            if not candidates:
                details = dict(seconds=(round + 1) * 10, arguments=args, effective_cpu=read_effective_cpu(info.hProcess, exe), committed_large_regions=[dict(base=region.BaseAddress, size=region.RegionSize, protect=region.Protect, type=region.Type) for region in probe.regions(info.hProcess) if region.RegionSize >= 1 << 20], private_GUI=private_windows(desktop, info.dwProcessId))
                (out / ('startup-not-ready-' + str((round + 1) * 10) + '.json')).write_text(json.dumps(details, indent=2) + '\n')
                print('Owned emulator RAM not ready at', (round + 1) * 10, 'seconds; no RAM read or guest pass claimed', flush=True)
                if (round + 1) * 10 < 180:
                    continue
            assert len(candidates) == 1, ('No unique guest RAM allocation', [(hex(r.BaseAddress), r.RegionSize) for r in candidates])
            base = candidates[0].BaseAddress
            data = b''.join((probe.read(info.hProcess, base + i, min(1 << 20, size - i)) for i in range(0, size, 1 << 20)))
            result = summarize(data)
            result['effective_cpu_model'] = read_effective_cpu(info.hProcess, exe)
            names = [x['name'] for x in result.get('processes', [])]
            print('Invisible checkpoint', cpu_label, (round + 1) * 10, 'seconds;', names, 'bugcheck', result.get('bugcheck'), flush=True)
            (out / f'checkpoint-{(round + 1) * 10}.json').write_text(json.dumps(result, indent=2) + '\n')
            if result.get('bugcheck', ['0x0'])[0] != '0x0':
                break
            if stop_when is not None and stop_when(result):
                break
            if all((name in names for name in ['csrss.exe', 'winlogon.exe', 'services.exe', 'lsass.exe'])):
                if logon_started is None:
                    logon_started = (round + 1) * 10
                if (round + 1) * 10 - logon_started >= post_logon_seconds:
                    break
        assert result is not None
        (out / 'guest-ram.bin').write_bytes(data)
        result = summarize(data)
        result['effective_cpu_model'] = read_effective_cpu(info.hProcess, exe)
        result.update(engine='86Box 5.2', cpu=cpu_label, invisible=True, private_desktop_never_activated=True, gui_input_used=False, host_screenshots_used=False, stopped_snapshot=False, pid=info.dwProcessId, elapsed_seconds=(round + 1) * 10, logon_subsystem_started_at_seconds=logon_started, first_capture_not_before_seconds=first_capture_seconds, logon_subsystem_observed_seconds=0 if logon_started is None else (round + 1) * 10 - logon_started)
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result, indent=2), flush=True)
    except Exception as error:
        result = {'engine': '86Box', 'invisible': True, 'started': bool(info.hProcess), 'error': str(error)}
        (out / 'result.json').write_text(json.dumps(result, indent=2) + '\n')
        print(result, flush=True)
        raise
    finally:
        if info.hProcess:
            if kernel.WaitForSingleObject(info.hProcess, 0) == 258:
                kernel.TerminateProcess(info.hProcess, 0)
                kernel.WaitForSingleObject(info.hProcess, 5000)
            kernel.CloseHandle(info.hProcess)
        user.CloseDesktop(desktop)
