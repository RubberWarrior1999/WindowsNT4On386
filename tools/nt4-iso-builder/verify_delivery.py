"""Verify the portable source delivery without running builder operations."""
from pathlib import Path
import hashlib,json
R=Path(__file__).resolve().parent
def main():
    manifest=json.loads((R/'MANIFEST-SHA256.json').read_text(encoding='utf8'))
    expected=manifest['files'];actual={p.relative_to(R).as_posix()for p in R.rglob('*')if p.is_file()and '__pycache__'not in p.parts and p.suffix!='.pyc' and p.name!='MANIFEST-SHA256.json'}
    if actual!=set(expected):raise ValueError('Source inventory differs')
    for name,info in expected.items():
        p=(R/name).resolve()
        if not p.is_relative_to(R):raise ValueError('Invalid source path')
        raw=p.read_bytes()
        if len(raw)!=info['bytes']or hashlib.sha256(raw).hexdigest()!=info['sha256']:raise ValueError('Source mismatch: '+name)
    print(json.dumps(dict(verified=True,source_files=len(expected),experiments_executed=False)))
if __name__=='__main__':main()
