"""Hash the completed v49 source and evidence, including raw JSONL traces."""
from v49_common import *


def main():
    assert read(OUT/'validation.json')['passed']
    assert not read(OUT/'validation.json')['integration_ready']
    assert read(OUT/'preservation-after.json') == read(OUT/'preservation-before.json')
    files = set()
    for directory, dirs, names in os.walk(OUT):
        # Private VM disks and copied full ROM libraries are outside this
        # file seal. RF's tiny synthetic firmware is separately included.
        dirs[:] = sorted(d for d in dirs if d not in ['vm', '__pycache__'])
        for name in names:
            path = Path(directory)/name
            if name == 'EVIDENCE-SEAL.json' or path.suffix.lower() in ['.img', '.iso', '.pyc', '.lock', '.publishing']:
                continue
            files.add(path)
    for path in ROOT.glob('*v49*'):
        if path.is_file():
            files.add(path)
    files.add(ROOT/'rf49_run.py')
    # The VM copies of custom firmware, config and records used by the new
    # standalone replays are independent from the generic VM ROM library.
    for root in [OUT/'RF-standalone-r2', OUT/'RF-package-validation-r1', OUT/'RF-package-replay-r2']:
        for path in root.rglob('*'):
            if path.is_file():
                files.add(path)
    artifacts = [dict(path=str(p.relative_to(ROOT)), sha256=sha(p), bytes=p.stat().st_size)
                 for p in sorted(files)]
    emit('EVIDENCE-SEAL.json', dict(artifacts=artifacts,
         protected_parent_seal_sha256=sha(PREV/'EVIDENCE-SEAL.json'),
         protected_hashes=read(OUT/'preservation-after.json')['distinct_hashes'],
         private_disk_images_included=False, raw_JSONL_traces_included=True,
         integration_ready=False))
    for row in read(OUT/'EVIDENCE-SEAL.json')['artifacts']:
        assert sha(ROOT/row['path']) == row['sha256'], row['path']
    print('V49 evidence seal verified:', len(artifacts), 'artifacts;',
          sum(r['bytes'] for r in artifacts), 'bytes; parent v48 preserved')


if __name__ == '__main__':
    main()
