"""Bounded v50 storage inventory and lossless NTFS compression of stopped tests."""
from v50_common import *
import ctypes
import shutil
import subprocess
import argparse
import msvcrt

G = ctypes.windll.kernel32.GetCompressedFileSizeW
G.argtypes=[ctypes.c_wchar_p,ctypes.POINTER(ctypes.c_ulong)]
G.restype=ctypes.c_ulong


def lower_own_priority():
    kernel=ctypes.WinDLL('kernel32',use_last_error=True)
    kernel.GetCurrentProcess.restype=ctypes.c_void_p
    kernel.SetPriorityClass.argtypes=[ctypes.c_void_p,ctypes.c_ulong]
    kernel.SetPriorityClass.restype=ctypes.c_int
    assert kernel.SetPriorityClass(kernel.GetCurrentProcess(),0x4000),ctypes.get_last_error()


def physical(path):
    high=ctypes.c_ulong()
    low=G(str(path),ctypes.byref(high))
    assert low!=0xffffffff or ctypes.windll.kernel32.GetLastError()==0
    return (high.value<<32)|low


def allocated_unique():
    seen=set();total=0
    for path in OUT.rglob('*'):
        if path.is_file():
            info=path.stat();key=(info.st_dev,info.st_ino)
            if key in seen:continue
            seen.add(key);total+=physical(path)
    return total


def inventory(label):
    disk=shutil.disk_usage(ROOT)
    files=[];seen=set();unique_total=0
    for path in OUT.rglob('*'):
        if path.is_file():
            info=path.stat();key=(info.st_dev,info.st_ino);size=physical(path)
            files.append(dict(path=str(path.relative_to(ROOT)),logical=info.st_size,physical=size,hardlink_identity=list(key)))
            if key not in seen:seen.add(key);unique_total+=size
    record=dict(disk_free=disk.free,disk_total=disk.total,files=len(files),
                logical_bytes=sum(r['logical']for r in files),physical_bytes=unique_total,
                largest=sorted(files,key=lambda r:r['physical'],reverse=True)[:20],
                hardlinks_counted_once=True)
    emit('storage-'+label+'.json',record)
    print('STORAGE',label,'free',disk.free,'v50 physical',record['physical_bytes'],flush=True)
    return record


def preflight(estimated_growth, large=False):
    free=shutil.disk_usage(ROOT).free
    assert free>=10_000_000_000,'Reserve floor reached'
    assert not large or free>=35_000_000_000,'Large outputs suspended below 35 GB'
    assert not estimated_growth>=10_000_000 or free>=25_000_000_000,'Only low-storage work below 25 GB'
    used=allocated_unique()
    assert used+estimated_growth<=5_000_000_000,'v50 net-growth budget exceeded'
    assert free-estimated_growth>=10_000_000_000
    return dict(free_before=free,physical_v50_before=used,estimated_growth=estimated_growth)


def sparse_estimate(path):
    nonzero=0
    with Path(path).open('rb') as stream:
        while block:=stream.read(65536):
            if any(block):nonzero+=len(block)
    return nonzero


def sparse_clone(source,destination):
    source=Path(source);destination=Path(destination)
    assert destination.resolve().is_relative_to(OUT.resolve())
    destination.parent.mkdir(parents=True,exist_ok=True)
    control=ctypes.windll.kernel32.DeviceIoControl
    control.argtypes=[ctypes.c_void_p,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,
                      ctypes.c_void_p,ctypes.c_ulong,ctypes.POINTER(ctypes.c_ulong),ctypes.c_void_p]
    control.restype=ctypes.c_int
    digest=hashlib.sha256();position=0;written=0
    with source.open('rb') as inp,destination.open('xb') as out:
        returned=ctypes.c_ulong()
        assert control(msvcrt.get_osfhandle(out.fileno()),0x900c4,None,0,None,0,ctypes.byref(returned),None),'NTFS sparse-file control unavailable; no dense fallback'
        # The CRT's truncate may explicitly fill an extended file with zeros.
        # SetEndOfFile preserves NTFS holes instead of allocating that fill.
        kernel=ctypes.windll.kernel32
        seek=kernel.SetFilePointerEx
        seek.argtypes=[ctypes.c_void_p,ctypes.c_longlong,ctypes.POINTER(ctypes.c_longlong),ctypes.c_ulong]
        seek.restype=ctypes.c_int
        eof=kernel.SetEndOfFile;eof.argtypes=[ctypes.c_void_p];eof.restype=ctypes.c_int
        handle=msvcrt.get_osfhandle(out.fileno());position_out=ctypes.c_longlong()
        assert seek(handle,source.stat().st_size,ctypes.byref(position_out),0) and eof(handle)
        while block:=inp.read(65536):
            digest.update(block)
            if any(block):out.seek(position);out.write(block);written+=len(block)
            position+=len(block)
        out.flush();os.fsync(out.fileno())
    assert sha(destination)==digest.hexdigest()
    attributes=ctypes.windll.kernel32.GetFileAttributesW
    attributes.argtypes=[ctypes.c_wchar_p];attributes.restype=ctypes.c_ulong
    actual=attributes(str(destination))
    assert actual!=0xffffffff and actual&0x200,'Sparse attribute absent'
    return dict(source=str(source),destination=str(destination),source_sha256=digest.hexdigest(),
                virtual_bytes=position,nonzero_bytes_written=written,physical_bytes=physical(destination),
                expanded_byte_identity_verified=True)


def allocated_ranges(path):
    class Range(ctypes.Structure):
        _fields_=[('offset',ctypes.c_longlong),('length',ctypes.c_longlong)]
    api=ctypes.WinDLL('kernel32',use_last_error=True).DeviceIoControl
    api.argtypes=[ctypes.c_void_p,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.c_void_p,ctypes.c_ulong,ctypes.POINTER(ctypes.c_ulong),ctypes.c_void_p]
    api.restype=ctypes.c_int
    output=[];at=0;size=Path(path).stat().st_size
    with Path(path).open('rb')as stream:
        while at<size:
            query=Range(at,size-at);buffer=(Range*2048)();count=ctypes.c_ulong()
            ok=api(msvcrt.get_osfhandle(stream.fileno()),0x940cf,ctypes.byref(query),ctypes.sizeof(query),ctypes.byref(buffer),ctypes.sizeof(buffer),ctypes.byref(count),None)
            assert ok or ctypes.get_last_error()==234,ctypes.get_last_error()
            rows=count.value//ctypes.sizeof(Range)
            output.extend(dict(offset=buffer[n].offset,length=buffer[n].length)for n in range(rows))
            if ok:break
            assert rows and buffer[rows-1].offset+buffer[rows-1].length>at
            at=buffer[rows-1].offset+buffer[rows-1].length
    return output


def compress_stopped():
    before=inventory('before-compression-01')
    # All of these emulator sessions have ended, including the failed firmware
    # control. Never touch the active r2 AddRef disk or protected parent trees.
    cohorts=['directdraw-vga386-r1','directdraw-s3-386-r1','directdraw-vga486-r1',
             'directdraw-vga486-r2','AddRef-component386-r1']
    targets=[]
    for cohort in cohorts:
        for path in (OUT/cohort).rglob('*'):
            if path.is_file() and path.stat().st_size>=1<<20 and path.suffix.lower()in['.img','.bin']:
                targets.append(path)
    rows=[]
    for path in sorted(targets):
        assert path.resolve().is_relative_to(OUT.resolve())
        digest=sha(path);old=physical(path)
        result=subprocess.run(['C:\\Windows\\System32\\compact.exe','/C','/I','/Q','/F',str(path)],
            capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
        assert result.returncode==0,(path,result.stdout[-1000:],result.stderr[-1000:])
        assert sha(path)==digest,('Compression changed file bytes',path)
        rows.append(dict(path=str(path.relative_to(ROOT)),sha256=digest,physical_before=old,physical_after=physical(path)))
        print('Compressed and SHA256 verified',path.relative_to(OUT),old,'->',rows[-1]['physical_after'],flush=True)
    after=inventory('after-compression-01')
    emit('storage-compression-01.json',dict(before=before,after=after,files=rows,
         all_content_hashes_preserved=True,files_deleted=0,protected_parent_files_modified=0,
         active_cohort_excluded='AddRef-component386-r2',
         logical_paths_unchanged=True,method='NTFS lossless compression; one stopped file at a time, below-normal priority'))


if __name__=='__main__':
    parser=argparse.ArgumentParser();parser.add_argument('operation',choices=['compress-stopped','inventory']);parser.add_argument('--label',default='periodic-01')
    args=parser.parse_args()
    if args.operation=='compress-stopped':compress_stopped()
    else:inventory(args.label)
