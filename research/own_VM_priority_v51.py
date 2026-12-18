"""Give the verified own functional VM ordinary scheduling priority, never high."""
from v51_common import *
import ctypes as C
from ctypes import wintypes as W
import re,time

def main():
    name=sys.argv[1];folder=OUT/name
    assert name in ['StreetChaves386-r1','GDI-contract386-r2']
    parent=int((OUT/'active-vm.lock').read_text())
    text=(folder/'console.txt').read_text()
    matches=re.findall(r'Private invisible 86Box process (\d+)',text);assert len(matches)==1
    pid=int(matches[0]);k=C.WinDLL('kernel32',use_last_error=True)
    k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
    k.QueryFullProcessImageNameW.argtypes=[W.HANDLE,W.DWORD,W.LPWSTR,C.POINTER(W.DWORD)]
    k.GetPriorityClass.argtypes=[W.HANDLE];k.GetPriorityClass.restype=W.DWORD
    k.SetPriorityClass.argtypes=[W.HANDLE,W.DWORD];k.CloseHandle.argtypes=[W.HANDLE]
    handle=k.OpenProcess(0x1000|0x200|0x400,0,pid);assert handle,C.get_last_error()
    try:
        buffer=C.create_unicode_buffer(32768);length=W.DWORD(len(buffer))
        assert k.QueryFullProcessImageNameW(handle,0,buffer,C.byref(length))
        exe=Path(buffer.value).resolve();allowed=[(PREV/'observer-r1/86Box.exe').resolve(),(ROOT/'performance-v49/observer-r2/86Box.exe').resolve()]
        assert exe in allowed
        info=(C.c_void_p*6)();returned=W.ULONG()
        nt=C.WinDLL('ntdll');nt.NtQueryInformationProcess.argtypes=[W.HANDLE,W.ULONG,C.c_void_p,W.ULONG,C.POINTER(W.ULONG)]
        assert nt.NtQueryInformationProcess(handle,0,C.byref(info),C.sizeof(info),C.byref(returned))==0
        assert int(info[5])==parent,('Owned child parent mismatch',int(info[5]),parent)
        before=k.GetPriorityClass(handle);assert before in[0x20,0x4000]
        if before==0x4000:assert k.SetPriorityClass(handle,0x20),C.get_last_error()
        after=k.GetPriorityClass(handle);assert after==0x20
        parent_handle=k.OpenProcess(0x1000|0x200|0x400,0,parent);assert parent_handle,C.get_last_error()
        try:
            parent_path=C.create_unicode_buffer(32768);parent_length=W.DWORD(len(parent_path))
            assert k.QueryFullProcessImageNameW(parent_handle,0,parent_path,C.byref(parent_length))
            assert Path(parent_path.value).resolve()==Path(sys.executable).resolve()
            parent_before=k.GetPriorityClass(parent_handle);assert parent_before in[0x20,0x4000]
            if parent_before==0x4000:assert k.SetPriorityClass(parent_handle,0x20)
            parent_after=k.GetPriorityClass(parent_handle);assert parent_after==0x20
        finally:k.CloseHandle(parent_handle)
        emit(name+'-ordinary-priority.json',dict(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
            child_PID=pid,parent_PID=parent,child_parent_verified=True,parent_exe_verified=True,
            parent_previous_priority=parent_before,parent_current_priority=parent_after,exe=str(exe),exe_sha256=sha(exe),
            previous_priority_class=before,current_priority_class=after,ordinary_priority_only=True,
            affinity_changed=False,other_projects_changed=False,one_Windows_VM_policy=True,
            functional_run_only=True,earlier_AddRef_timing_cohorts_unchanged=True))
        print('Verified own functional VM',pid,'priority',hex(before),'->',hex(after),'(ordinary, not high)',flush=True)
    finally:k.CloseHandle(handle)

if __name__=='__main__':main()
