"""Plan and archive obsolete NT4 test media; this program deletes nothing."""
from restore_images import *
import ctypes as C,os,datetime

NAMES=['boot-cd-classic.img','disk-cas-lab.img','ntfs-secondary.img']

def allocated(path):
    kernel=C.WinDLL('kernel32',use_last_error=True);kernel.GetCompressedFileSizeW.argtypes=[C.c_wchar_p,C.POINTER(C.c_ulong)];kernel.GetCompressedFileSizeW.restype=C.c_ulong
    high=C.c_ulong();C.set_last_error(0);low=kernel.GetCompressedFileSizeW(str(Path(path).resolve()),C.byref(high));assert low!=0xffffffff or C.get_last_error()==0
    return (high.value<<32)|low

def publish(path,value):
    blob=(json.dumps(value,indent=2)+'\n').encode();assert not path.exists(),('Do not overwrite evidence',path);path.parent.mkdir(parents=True,exist_ok=True);path.write_bytes(blob)

def archive(path,base,base_hash):
    target_hash=sha(path);size=path.stat().st_size;assert size==base.stat().st_size
    rel=path.relative_to(ROOT).as_posix();key=rel;case=path.parent.parent.relative_to(ROOT).as_posix()
    entry=dict(key=key,case=case,original_relative_path=rel,path=str(path),size=size,sha256=target_hash,base=base.relative_to(ROOT).as_posix(),base_sha256=base_hash,allocated_bytes_before=allocated(path),mtime_ns=path.stat().st_mtime_ns,kind='copy' if target_hash==base_hash else 'delta')
    if entry['kind']=='copy':return entry
    block_size=65536;capsule=HERE/'capsules'/(hashlib.sha256(rel.encode()).hexdigest()[:24]+'.nt4diskdelta');assert not capsule.exists();capsule.parent.mkdir(exist_ok=True)
    header=dict(size=size,sha256=target_hash,base_sha256=base_hash,block_size=block_size);encoded=json.dumps(header,separators=(',',':')).encode();count=0;actual=C.c_uint64(0)
    check=hashlib.sha256()
    with path.open('rb') as original,base.open('rb') as source,capsule.open('xb') as out:
        out.write(MAGIC+struct.pack('<I',len(encoded))+encoded);offset=0
        while data:=original.read(block_size):
            old=source.read(block_size);assert len(old)==len(data);check.update(data)
            if old!=data:
                compressed=zlib.compress(data,9);out.write(struct.pack('<QII',offset,len(data),len(compressed))+compressed);count+=1
            offset+=len(data)
        assert not source.read(1) and check.hexdigest()==target_hash
        out.write(struct.pack('<QII',END,0,0))
    entry.update(block_size=block_size,changed_blocks=count,capsule=capsule.relative_to(HERE).as_posix(),capsule_sha256=sha(capsule),capsule_size=capsule.stat().st_size)
    return entry

def main():
    assert not (HERE/'manifest.json').exists()
    protected=read(ROOT/'superopt-v40/preservation.json')['checks'];protected_paths={Path(r['path']).resolve()for r in protected}
    retained=[]
    for r in protected:
        p=Path(r['path']);expected=r['expected'];assert sha(p)==expected
        retained.append(dict(path=str(p),sha256=expected,reason='protected reference or reconstruction input'))
    cases=ROOT/'superopt-v43/windows';qualified=[]
    for d in cases.iterdir():
        result=d/'windows-result.json';disk=d/'vm/disk-cas-lab.img'
        if result.exists() and disk.exists():
            value=read(result)
            if value.get('CPU_qualified') and value.get('V43',[0,0,0])[2]==0x43b0d00d:qualified.append(d)
    latest=max(qualified,key=lambda d:(d/'vm/disk-cas-lab.img').stat().st_mtime_ns);assert latest.name=='am386-dx40-performance-v43-B6'
    old_cases=sorted(d for d in cases.iterdir()if d.is_dir() and d!=latest and (d/'vm/disk-cas-lab.img').exists())
    old_cases.append(ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact')
    bases={n:ROOT/'superopt-v35/workload-runtime/vm'/n for n in NAMES};base_hashes={n:sha(p)for n,p in bases.items()};entries=[]
    for d in old_cases:
        for name in NAMES:
            path=(d/'vm'/name).resolve();assert path.is_relative_to(ROOT) and path not in protected_paths and not path.is_symlink()
            entry=archive(path,bases[name],base_hashes[name]);entries.append(entry);print('Archived',entry['kind'],entry['original_relative_path'],flush=True)
    assert len(entries)==30
    for name in NAMES:
        p=latest/'vm'/name;retained.append(dict(path=str(p),sha256=sha(p),reason='latest tested VM v43 B6',size=p.stat().st_size))
    for path in [ROOT/'vm/original-386/boot-cd-classic.img',ROOT/'vm/arith-v23-maxperf30-r2-386/boot-cd-classic.img']:
        retained.append(dict(path=str(path),sha256=sha(path),reason='boot input of retained reference VM'))
    iso=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso';assert sha(iso)==read(ROOT/'documentation/recovery/manifest.json')['targets']['v25']['sha256']
    assert len(list(ROOT.parent.glob('Windows NT 4.0*.iso')))==1
    recovery=ROOT/'documentation/recovery';package=read(recovery/'manifest.json')
    for entry in package['targets'].values():assert sha(recovery/entry['file'])==entry['packed_sha256']
    value=dict(format='NT4 exact disposable disk recovery 1',created_user_date='2026-12-05',project_root=str(ROOT),latest_VM=str(latest/'vm'),latest_ISO=str(iso),entries=entries,retained=retained,
        base_dependencies=[dict(path=str(p),sha256=base_hashes[n])for n,p in bases.items()],
        logical_bytes_to_remove=sum(e['size']for e in entries),allocated_bytes_to_remove=sum(e['allocated_bytes_before']for e in entries),capsule_bytes=sum(e.get('capsule_size',0)for e in entries),
        old_ISOs_to_delete=[],scope='NT4 only; other projects not included',verification_required_before_delete=True,protected_files_touched=False)
    publish(HERE/'manifest.json',value)
    for n,expected in base_hashes.items():assert sha(bases[n])==expected
    publish(HERE/'package-qualification.json',dict(base_inputs_unchanged=True,packed_capsules=[dict(path=e['capsule'],sha256=e['capsule_sha256'])for e in entries if e['kind']=='delta'],ISO_recovery_components_hash_verified=True,expanded_roundtrip_required=True))
    print('Archived',len(entries),'images;',value['logical_bytes_to_remove'],'logical bytes;',value['capsule_bytes'],'capsule bytes',flush=True)

if __name__=='__main__':main()
