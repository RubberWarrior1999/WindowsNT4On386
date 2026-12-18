"""Small filesystem probe before relying on sparse VM allocation estimates."""
from storage_v50 import *


def main():
    budget=preflight(10_000_000)
    source=OUT/'storage-probes/source-r1.bin'
    destination=OUT/'storage-probes/sparse-r2.bin'
    if not source.exists():
        source.parent.mkdir(parents=True,exist_ok=True)
        with source.open('xb')as stream:
            stream.write(b'A'*65536);stream.write(bytes(4*1024*1024));stream.write(b'Z'*65536)
    clone=sparse_clone(source,destination)
    ranges=allocated_ranges(destination)
    allocated=sum(r['length']for r in ranges)
    assert allocated<=262144 and allocated<source.stat().st_size/8
    assert sha(source)==sha(destination)
    emit('sparse-filesystem-qualification.json',dict(passed=True,preflight=budget,clone=clone,
         queried_allocated_ranges=ranges,queried_allocated_bytes=allocated,
         full_virtual_byte_identity=True,method='FSCTL_SET_SPARSE + SetEndOfFile, skipping zero blocks',
         earlier_CRT_extension_requires_post_run_extent_review=True,
         no_active_VM_file_modified=True))
    print('NTFS sparse qualification PASS: virtual',source.stat().st_size,'allocated',allocated,flush=True)


if __name__=='__main__':main()
