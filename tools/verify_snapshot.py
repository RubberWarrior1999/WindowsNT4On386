"""Verify exported research bytes without importing or executing archive code."""
from pathlib import Path, PurePosixPath
import csv
import hashlib
import tarfile

def main():
    root=Path(__file__).resolve().parents[1]
    catalog=root/'catalog/SOURCE-FILES.csv'
    count=0
    seen=set()
    packed={}
    with catalog.open(newline='',encoding='utf8')as f:
        for row in csv.DictReader(f):
            rel=row['path'];key=PurePosixPath(rel)
            if key.is_absolute() or '..' in key.parts or rel in seen:
                raise ValueError('Invalid or duplicate catalog path')
            seen.add(rel)
            if row.get('archive'):
                packed.setdefault(row['archive'],[]).append(row)
                continue
            p=(root/'research'/rel).resolve()
            if not p.is_relative_to(root/'research'):raise ValueError('Research link escapes the repository')
            if p.stat().st_size!=int(row['bytes']):raise ValueError('Size mismatch '+rel)
            with p.open('rb')as stream:h=hashlib.file_digest(stream,'sha256').hexdigest()
            if h!=row['sha256']:raise ValueError('Hash mismatch '+rel)
            count+=1
    actual={p.relative_to(root/'research').as_posix()for p in (root/'research').rglob('*')if p.is_file()}
    archive_paths=set()
    for name,rows in packed.items():
        archive=(root/name).resolve()
        if not archive.is_relative_to(root/'archives'):raise ValueError('Invalid archive path')
        with tarfile.open(archive,'r:gz')as t:
            members=t.getmembers()
            if len(members)!=len(rows):raise ValueError('Archive member count')
            expected={'research/'+r['path']:r for r in rows}
            visited=set()
            for m in members:
                if not m.isfile()or m.name not in expected or m.name in visited:raise ValueError('Invalid archive member')
                visited.add(m.name);r=expected[m.name]
                if m.size!=int(r['bytes']):raise ValueError('Archive member size')
                h=hashlib.sha256()
                with t.extractfile(m)as stream:
                    for block in iter(lambda:stream.read(1<<20),b''):h.update(block)
                if h.hexdigest()!=r['sha256']:raise ValueError('Archive hash mismatch '+m.name)
                archive_paths.add(r['path']);count+=1
    if actual|archive_paths!=seen or actual&archive_paths:raise ValueError('Uncatalogued or missing research files')
    print('Verified',count,'research files. No experiment executed.')
if __name__=='__main__':main()
