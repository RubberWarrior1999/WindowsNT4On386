"""Hash retained v50 evidence in place, without duplicating VM media."""
from v50_common import *
import argparse
from storage_v50 import lower_own_priority

EXCLUDED={'EVIDENCE-SEAL.json','SEAL-VERIFICATION.json','storage-final-after-seal.json'}


def verify():
    seal=read(OUT/'EVIDENCE-SEAL.json')
    assert sha(PREV/'EVIDENCE-SEAL.json')==seal['parent_v49_seal_sha256']
    cache={}
    for row in seal['artifacts']:
        path=ROOT/row['path']; info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        assert info.st_size==row['bytes'] and cache[key]==row['sha256'],row['path']
    for row in read(OUT/'preservation-after.json')['rows']:
        assert sha(row['path'])==row['sha256'],row['path']
    result=dict(passed=True,seal_sha256=sha(OUT/'EVIDENCE-SEAL.json'),
                artifacts=len(seal['artifacts']),unique_files_hashed=len(cache),
                protected_hashes=3364,parent_v49_verified=True,
                read_only_artifact_verification=True)
    emit('SEAL-VERIFICATION.json',result)
    print(json.dumps(result),flush=True)


def main():
    lower_own_priority()
    parser=argparse.ArgumentParser();parser.add_argument('--verify',action='store_true');args=parser.parse_args()
    if args.verify:verify();return
    assert read(OUT/'validation.json')['passed']
    paths=[p for p in OUT.rglob('*')if p.is_file() and p.name not in EXCLUDED
           and '__pycache__' not in p.parts and p.suffix not in ['.pyc','.lock','.publishing']]
    paths.extend(p for p in ROOT.glob('*v50*')if p.is_file())
    rows=[];cache={}
    for path in sorted(set(paths)):
        info=path.stat();key=(info.st_dev,info.st_ino)
        if key not in cache:cache[key]=sha(path)
        rows.append(dict(path=str(path.relative_to(ROOT)),sha256=cache[key],bytes=info.st_size))
    emit('EVIDENCE-SEAL.json',dict(version='NT4 Performance v50',
        parent_v49_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
        protected_hashes=3364,artifacts=rows,unique_files_hashed=len(cache),
        logical_path_bytes=sum(r['bytes']for r in rows),
        artifact_contents_copied=False,private_disks_hashed_in_place=True,
        excluded_final_metadata=sorted(EXCLUDED),
        system_candidate_admitted=False,new_ISO=False))
    verify()


if __name__=='__main__':main()
