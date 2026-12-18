"""Install CPU guards into the offline final disk, preserving a small undo.

No full disk clone: the larger kernel fits the already allocated FAT16 chain.
Acquire an exclusive Windows handle for the entire update; preserve every disk
byte outside that chain and its directory size field. --apply performs writes.
"""
from pathlib import Path
import sys,json,hashlib,struct,os,ctypes,msvcrt
from ctypes import wintypes
from inspect_installed_boot import FAT16
ROOT=Path(__file__).resolve().parent;VM=(ROOT/'vm/original-386').resolve()
SOURCE=VM/'disk-386-v12.img';TARGET=VM/'disk-386-v13.img';CONFIG=VM/'86box.cfg'
UNDO=ROOT/'reports/kernel-v13-install';GUEST='/WINNT/SYSTEM32/NTOSKRNL.EXE'
def sha(b):return hashlib.sha256(b).hexdigest()
def exclusive(path):
    k=ctypes.WinDLL('kernel32',use_last_error=True)
    k.CreateFileW.argtypes=[wintypes.LPCWSTR,wintypes.DWORD,wintypes.DWORD,ctypes.c_void_p,wintypes.DWORD,wintypes.DWORD,wintypes.HANDLE]
    k.CreateFileW.restype=wintypes.HANDLE
    handle=k.CreateFileW(str(path),0xc0000000,0,None,3,0x80,None)
    if handle==ctypes.c_void_p(-1).value:raise ctypes.WinError(ctypes.get_last_error())
    return os.fdopen(msvcrt.open_osfhandle(handle,os.O_RDWR|os.O_BINARY),'r+b',buffering=0)
def outside_hash(f,ranges,size):
    digest=hashlib.sha256();pos=0
    for start,end in sorted(ranges)+[(size,size)]:
        assert start>=pos
        f.seek(pos);left=start-pos
        while left:
            b=f.read(min(left,1<<20));assert b;digest.update(b);left-=len(b)
        pos=end
    return digest.hexdigest()
def main():
    tests=json.loads((ROOT/'reports/kernel-386-v13-tests.json').read_text())
    assert tests['passed']
    payload=(ROOT/'kernel-386-v13/ntoskrnl.exe').read_bytes()
    m=json.loads((ROOT/'kernel-386-v13/ntoskrnl.exe.manifest.json').read_text())
    assert sha(payload)==m['output_sha256']
    for path in [SOURCE,TARGET]:
        assert path.parent.resolve()==VM and path.resolve().is_relative_to(ROOT.resolve())
    assert SOURCE.exists() and not TARGET.exists()
    cfg=CONFIG.read_bytes();oldsetting=b'hdd_02_fn = disk-386-v12.img';newsetting=b'hdd_02_fn = disk-386-v13.img'
    assert cfg.count(oldsetting)==1
    fs=FAT16(SOURCE);entry=fs.files[GUEST];old=fs.content(GUEST)
    assert sha(old)==m['previous_kernel_sha256'],'Installed kernel is not the expected final v12'
    clusters=fs.clusters(entry['cluster']);clbytes=fs.spc*fs.bps
    assert len(payload)<=len(clusters)*clbytes,'Refuse to expand FAT allocation'
    owned=set(clusters)
    for name,e in fs.files.items():
        if name!=GUEST:assert not owned.intersection(fs.clusters(e['cluster']))
    starts=[fs.dataat+(c-2)*clbytes for c in clusters]
    offsets=[(at,at+clbytes) for at in starts];sizeat=entry['dir_offset']+28
    ranges=offsets+[(sizeat,sizeat+4)]
    allocation=b''.join(fs.read(at,clbytes) for at in starts)
    oldsize=fs.read(sizeat,4);oldfat=fs.fat;fs.close()
    plan={'source':str(SOURCE),'target':str(TARGET),'guest_file':GUEST,
          'old_kernel_sha256':sha(old),'new_kernel_sha256':sha(payload),'old_size':len(old),'new_size':len(payload),
          'allocated_capacity':len(allocation),'allocated_clusters':len(clusters),'fat_allocation_unchanged':True,
          'undo_directory':str(UNDO)}
    if '--apply' not in sys.argv:print(json.dumps(plan,indent=2));return
    assert not UNDO.exists(),'An installation/undo directory already exists; inspect before retrying'
    with exclusive(SOURCE) as f:
        assert b''.join((f.seek(at),f.read(clbytes))[1] for at in starts)==allocation
        f.seek(sizeat);assert f.read(4)==oldsize
        outside_before=outside_hash(f,ranges,SOURCE.stat().st_size)
        UNDO.mkdir();(UNDO/'kernel-v12-allocated-bytes.bin').write_bytes(allocation)
        (UNDO/'86box.cfg.before-v13').write_bytes(cfg)
        undo={'source_filename':SOURCE.name,'target_filename':TARGET.name,'cluster_bytes':clbytes,
              'cluster_disk_offsets':starts,'size_field_offset':sizeat,'original_size_bytes':oldsize.hex(),
              'allocation_backup_sha256':sha(allocation),'original_kernel_sha256':sha(old)}
        (UNDO/'undo.json').write_text(json.dumps(undo,indent=2)+'\n')
        padded=payload.ljust(len(allocation),b'\0')
        try:
            for index,at in enumerate(starts):f.seek(at);assert f.write(padded[index*clbytes:(index+1)*clbytes])==clbytes
            f.seek(sizeat);assert f.write(struct.pack('<I',len(payload)))==4
            f.flush();os.fsync(f.fileno())
            actual=b''.join((f.seek(at),f.read(clbytes))[1] for at in starts)
            assert actual==padded
            outside_after=outside_hash(f,ranges,SOURCE.stat().st_size)
            assert outside_after==outside_before
        except BaseException:
            for index,at in enumerate(starts):f.seek(at);f.write(allocation[index*clbytes:(index+1)*clbytes])
            f.seek(sizeat);f.write(oldsize);f.flush();os.fsync(f.fileno());raise
    # Rename only between the two absolute files checked above; never move a
    # directory. Configuration update is atomic and the prior bytes survive.
    assert SOURCE.resolve().parent==TARGET.resolve().parent==VM
    SOURCE.rename(TARGET)
    try:
        tmp=VM/'86box.cfg.v13-tmp';assert not tmp.exists()
        tmp.write_bytes(cfg.replace(oldsetting,newsetting));tmp.replace(CONFIG)
    except BaseException:
        TARGET.rename(SOURCE);raise
    check=FAT16(TARGET)
    assert check.content(GUEST)==payload and check.fat==oldfat
    assert check.clusters(entry['cluster'])==clusters;check.close()
    plan.update(offline_exclusive_lock=True,installed=True,configuration_updated=True,
                all_other_disk_bytes_unchanged=True,outside_changed_ranges_sha256=outside_before,
                boot_tested=False,undo_backup_bytes=len(allocation)+len(cfg))
    (ROOT/'reports/kernel-v13-installed.json').write_text(json.dumps(plan,indent=2)+'\n')
    print(json.dumps(plan,indent=2))
if __name__=='__main__':main()
