"""Reclaim only stopped v50 files, verifying full raw bytes before and after."""
from storage_v50 import *


def punch_verified_zero_runs(path):
    assert path.resolve().is_relative_to(OUT.resolve())
    before=sha(path);runs=[];start=None;at=0
    with path.open('rb')as stream:
        while block:=stream.read(65536):
            zero=not any(block)
            if zero and start is None:start=at
            if not zero and start is not None:runs.append((start,at));start=None
            at+=len(block)
    if start is not None:runs.append((start,at))
    class ZeroData(ctypes.Structure):
        _fields_=[('offset',ctypes.c_longlong),('beyond',ctypes.c_longlong)]
    api=ctypes.WinDLL('kernel32',use_last_error=True).DeviceIoControl
    api.argtypes=[ctypes.c_void_p,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.POINTER(ctypes.c_ulong),ctypes.c_void_p]
    api.restype=ctypes.c_int
    old=physical(path)
    with path.open('r+b')as stream:
        handle=msvcrt.get_osfhandle(stream.fileno());returned=ctypes.c_ulong()
        assert api(handle,0x900c4,None,0,None,0,ctypes.byref(returned),None)
        for begin,end in runs:
            query=ZeroData(begin,end)
            assert api(handle,0x980c8,ctypes.byref(query),ctypes.sizeof(query),None,0,ctypes.byref(returned),None),ctypes.get_last_error()
        stream.flush();os.fsync(stream.fileno())
    assert sha(path)==before
    ranges=allocated_ranges(path)
    result=dict(path=str(path.relative_to(ROOT)),sha256=before,physical_before=old,
                physical_after=physical(path),zero_runs=len(runs),
                zero_bytes_deallocated_or_marked=sum(b-a for a,b in runs),
                queried_allocated_bytes=sum(r['length']for r in ranges),
                full_virtual_bytes_unchanged=True)
    print('Verified zero ranges',path.name,old,'->',result['physical_after'],flush=True)
    return result


def main():
    lower_own_priority()
    assert read(OUT/'multiply-S3-profile386-r1-result.json')['final_state'][2]==0x43b0d00d
    assert read(OUT/'AddRef-component386-r2-result.json')['final_state'][2]==0x43b0d00d
    before=inventory('before-final-compaction')
    rows=[]
    for path in sorted((OUT/'multiply-S3-profile386-r1/vm').glob('*.img')):
        rows.append(punch_verified_zero_runs(path))
    compressed=[]
    targets=list((OUT/'AddRef-component386-r2/vm').glob('*.img'))
    targets += [OUT/'AddRef-component386-r2/reports/run/guest-ram.bin',OUT/'multiply-S3-profile386-r1/reports/run/guest-ram.bin']
    for path in targets:
        digest=sha(path);size=physical(path)
        result=subprocess.run(['C:\\Windows\\System32\\compact.exe','/C','/I','/Q','/F',str(path)],capture_output=True,
                               creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        assert result.returncode==0 and sha(path)==digest
        compressed.append(dict(path=str(path.relative_to(ROOT)),sha256=digest,physical_before=size,physical_after=physical(path)))
        print('Compressed stopped file',path.name,size,'->',physical(path),flush=True)
    after=inventory('final-compaction')
    emit('storage-compaction-02.json',dict(before=before,after=after,sparse_zero_range_checks=rows,
         compressed=compressed,all_bytes_and_hashes_preserved=True,files_deleted=0,
         first_sparse_attempt_note='CRT extension initially allocated zero-filled ranges despite sparse attribute; independently qualified SetEndOfFile method for future use and punched only verified zero runs after this VM stopped.',
         no_active_or_protected_file_modified=True))


if __name__=='__main__':main()
