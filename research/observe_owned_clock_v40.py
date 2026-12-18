"""Passive clock attestation for an explicitly named experimental 86Box PID.

Reuses immutable symbol/ABI evidence. Never searches other applications, writes
process memory, pages guest memory in, or changes the VM configuration.
"""
from calibrate_direct_cpu_v40 import Reader, OUT, ROOT, core, PROFILES, C, W
from pathlib import Path
import sys,json,math,datetime,os

def main(pid,case):
    folder=OUT/'windows'/case
    assert folder.is_dir() and (folder/'extended-prepared.json').exists()
    assert not (folder/'effective-model-live.json').exists()
    requested=json.loads((folder/'prepared.json').read_text())['CPU']
    binding_path=OUT/'clock-calibration-direct-model/symbol-binding.json'
    binding=json.loads(binding_path.read_text())
    exe=(OUT/'observer/86Box.exe').resolve()
    assert core.sha(exe.read_bytes())==binding['exe_sha256']
    header=ROOT.parent/'86box-eisa-master-local/source/src/cpu/cpu_table.h'
    assert core.sha(header.read_bytes())==binding['CPU_header_sha256']
    assert binding['ABI_layout_compiler_checked']
    reader=Reader.__new__(Reader);reader.exe=exe;reader.sha=binding['exe_sha256'];reader.symbols=binding['symbol_RVAs']
    kernel=C.WinDLL('kernel32',use_last_error=True)
    kernel.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];kernel.OpenProcess.restype=W.HANDLE
    kernel.CloseHandle.argtypes=[W.HANDLE]
    handle=kernel.OpenProcess(0x410,False,pid)
    if not handle:
        actual=dict(status='UNKNOWN',error='OpenProcess failed; process may already have exited',winerror=C.get_last_error(),exe_sha256=reader.sha)
    else:
        try:actual=reader(handle,exe)
        finally:kernel.CloseHandle(handle)
    passed=actual.get('status')=='OBSERVED' and actual['family']==requested['family'] and actual['hz']==requested['speed'] and actual['multiplier']==requested['multi'] and math.isclose(actual['bus_hz'],requested['speed']/requested['multi'],rel_tol=1e-8)
    result=dict(pid=pid,case=case,requested=requested,effective_model=actual,passed=passed,
        observed_utc=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        symbol_binding_sha256=core.sha(binding_path.read_bytes()),
        requested_config_sha256=core.sha((folder/'extended-requested.cfg').read_bytes()),
        observation_is_clock_only_not_guest_functional_certificate=True)
    dest=folder/'effective-model-live.json'
    with dest.open('x',encoding='utf-8') as f:json.dump(result,f,indent=2)
    print(case,'effective clock:',actual,'passed:',passed,flush=True)
    assert passed,'Unknown or wrong model cannot qualify this run'

if __name__=='__main__':main(int(sys.argv[1]),sys.argv[2])
