"""Preserve a closed private RAW cohort as verified changed blocks, without another disk copy."""
from v58_common import *
import zipfile
from storage_v58 import preflight
BLOCK=65536
def main():
    cohort=sys.argv[1];folder=OUT/cohort;vm=(OUT/sys.argv[2])if len(sys.argv)>2 else folder/'vm';base=ROOT/'performance-v50/directdraw-s3-386-r1/vm'
    assert not LOCK.exists() and not(OUT/'active-vm.lock').exists() and vm.resolve()==WORK.resolve()
    assert (OUT/(cohort+'-result.json')).exists(), 'A closed runtime result, complete or negative, is required'
    preflight(100_000_000)
    target=folder/'closed-checkpoint-delta.zip';assert not target.exists()
    manifest=dict(format='NT4-v52-block-delta-1',block_bytes=BLOCK,base=str(base.relative_to(ROOT)),disks=[],files=[])
    stored=set()
    with zipfile.ZipFile(target,'x',compression=zipfile.ZIP_DEFLATED,compresslevel=6)as archive:
        for current in sorted(vm.glob('*.img')):
            original=base/current.name;assert current.stat().st_size==original.stat().st_size
            changes=[];a=hashlib.sha256();b=hashlib.sha256();offset=0
            with original.open('rb')as inp,current.open('rb')as out:
                while block:=inp.read(BLOCK):
                    data=out.read(BLOCK);assert len(data)==len(block);a.update(block);b.update(data)
                    if data!=block:
                        digest=hashlib.sha256(data).hexdigest();key='blocks/'+digest
                        if key not in stored:archive.writestr(key,data);stored.add(key)
                        changes.append(dict(offset=offset,length=len(data),key=key,sha256=digest))
                    offset+=len(block)
                assert not out.read(1)
            manifest['disks'].append(dict(name=current.name,length=offset,base_sha256=a.hexdigest(),sha256=b.hexdigest(),changes=changes))
        for p in sorted(vm.rglob('*')):
            if not p.is_file()or p.suffix.lower()=='.img':continue
            data=p.read_bytes();name='files/'+p.relative_to(vm).as_posix();archive.writestr(name,data)
            manifest['files'].append(dict(name=name,sha256=hashlib.sha256(data).hexdigest(),bytes=len(data)))
        archive.writestr('manifest.json',json.dumps(manifest,indent=2)+'\n')
    # Rebuild each byte stream from the frozen base plus compressed blocks.
    # Verification consumes no temporary full image and checks ZIP CRC as well.
    with zipfile.ZipFile(target)as archive:
        assert archive.testzip()is None
        for row in manifest['disks']:
            current=vm/row['name'];original=base/row['name'];assert sha(original)==row['base_sha256']
            changes={r['offset']:r for r in row['changes']};digest=hashlib.sha256();offset=0
            with original.open('rb')as inp:
                while block:=inp.read(BLOCK):
                    if offset in changes:
                        r=changes[offset];block=archive.read(r['key']);assert len(block)==r['length']and hashlib.sha256(block).hexdigest()==r['sha256']
                    digest.update(block);offset+=len(block)
            assert digest.hexdigest()==row['sha256']==sha(current)
        for row in manifest['files']:assert hashlib.sha256(archive.read(row['name'])).hexdigest()==row['sha256']
    emit(cohort+'-compact-checkpoint.json',dict(passed=True,archive=str(target.relative_to(ROOT)),archive_sha256=sha(target),
      archive_bytes=target.stat().st_size,base_immutable=True,full_stream_reconstruction_SHA256_verified=True,
      ZIP_CRC_verified=True,manifest=manifest,may_reuse_private_working_disks=True,
      previous_disk_state_is_preserved_by_verified_delta=True,full_duplicate_disks_created=0))
    print('Closed checkpoint verified:',target.name,target.stat().st_size,'bytes; working disks may be reused',flush=True)
if __name__=='__main__':main()
