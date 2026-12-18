"""Seal completed v41 research without treating disposable media as references."""
from v41_common import ROOT, OUT, sha, put, read
import json

def main():
    destination = OUT / 'EVIDENCE-SEAL.json'
    assert not destination.exists(), 'Historical evidence seals are immutable'
    assert (OUT / 'INFORME-ES.md').exists()
    assert read(OUT / 'preservation-final.json')['passed']
    selected = {p for p in ROOT.glob('*v41*') if p.is_file()}
    allowed = {'.json', '.md', '.txt', '.py', '.h', '.c', '.ps1', '.exe', '.dll', '.sys', '.bin', '.rom', '.asm', '.cfg', '.ini', '.smt2', '.csv', '.tsv'}
    for p in OUT.rglob('*'):
        if p.is_file() and p.suffix.lower() in allowed and '__pycache__' not in p.parts and p != destination:
            selected.add(p)
    rows = []
    for p in sorted(selected):
        before = p.stat()
        digest = sha(p)
        after = p.stat()
        assert (before.st_size, before.st_mtime_ns) == (after.st_size, after.st_mtime_ns), p
        rows.append(dict(path=str(p.relative_to(ROOT)), bytes=after.st_size, sha256=digest))
    payload = dict(artifacts=rows, scope='Completed v41 sources, payloads and structured evidence',
                   disposable_VM_media_included=False, raw_RAM_and_trace_files_remain_available=True,
                   production_certificate=False)
    put(destination, (json.dumps(payload, indent=2) + '\n').encode())
    print(json.dumps(dict(sealed=len(rows), bytes=sum(r['bytes'] for r in rows), path=str(destination))))

if __name__ == '__main__':
    main()
