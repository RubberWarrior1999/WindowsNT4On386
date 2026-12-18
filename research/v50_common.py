"""Independent NT4 v50 publications, extending the protected v49 chain."""
from v49_common import ROOT, REF, Path, read, sha, put, pe, json, os, sys, struct
import hashlib
OUT = ROOT/'performance-v50'
PREV = ROOT/'performance-v49'


def emit(name, value):
    put(OUT/name, (json.dumps(value, indent=2)+'\n').encode('utf-8'))


def preserve(stage):
    expected = {str(Path(r['path']).resolve()): r['sha256']
                for r in read(PREV/'preservation-after.json')['rows']}
    parent = read(PREV/'EVIDENCE-SEAL.json')
    for r in parent['artifacts']:
        expected[str((ROOT/r['path']).resolve())] = r['sha256']
    expected[str(PREV/'EVIDENCE-SEAL.json')] = sha(PREV/'EVIDENCE-SEAL.json')
    for path, digest in expected.items():
        assert sha(path) == digest, path
    result = dict(passed=True, inherited_v49_protected_hashes=2924,
                  distinct_hashes=len(expected),
                  rows=[dict(path=p, sha256=h) for p, h in sorted(expected.items())])
    if stage != 'before':
        assert result == read(OUT/'preservation-before.json')
    emit('preservation-'+stage+'.json', result)
    print('v50 preservation', stage, 'PASS', len(expected), flush=True)


if __name__ == '__main__':
    preserve(sys.argv[1] if len(sys.argv)>1 else 'before')
