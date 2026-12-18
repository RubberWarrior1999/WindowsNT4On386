"""Integrity verification only; do not replay any accepted experiment."""
from v54_common import *
import v53_common as parent

def main():
    expected=parent.expected_parent();cache={}
    for n,(filename,digest) in enumerate(sorted(expected.items())):
        path=Path(filename);info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        assert cache[key]==digest,filename
        if n and n%4000==0:print('Protected references',n,'/',len(expected),flush=True)
    receipt=ROOT/'performance-v53/DDRAW-CONTINUATION-20261208-RECEIPT.json'
    assert sha(receipt)==read(OUT/'resume-verification.json')['parent_receipt_sha256']
    rows=read(receipt)['artifacts']
    for row in rows:assert sha(ROOT/row['path'])==row['sha256'],row['path']
    iso=ROOT.parent/'Windows NT 4.0 - 386 v25 boolean contexts experimental.iso'
    assert sha(iso)=='09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606'
    emit('inheritance-verification.json',dict(passed=True,protected_paths=len(expected),
        unique_files_hashed=len(cache),parent_v53_receipt_sha256=sha(receipt),
        parent_v53_artifacts_verified=len(rows),Strict_ISO_v25_unchanged=True,
        ISO_SHA256=sha(iso),arithmetic_proofs_or_accepted_tests_replayed=False,
        scope='File integrity only; no new compatibility/admission certificate'))
    print('Inherited references, 412 R53 artifacts and Strict ISO verified',flush=True)

if __name__=='__main__':main()
