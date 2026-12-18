"""Offline exact restoration. Python standard library only; never overwrites.

The compressed v12 base + forward deltas restore v12/v21/v22/v25 without any
original ISO. A compressed v19 disk seed preserves legacy lab reproducibility.
"""
from pathlib import Path
import argparse,hashlib,json,struct,zlib
HERE=Path(__file__).resolve().parent
MAGIC=b'NT4DLT1\0'
def digest(path):
 with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def apply_delta(destination,entry):
 assert digest(destination)==entry['base_sha256'],'Intermediate ISO/base hash mismatch'
 path=HERE/entry['file'];assert digest(path)==entry['packed_sha256'],'Delta capsule hash mismatch'
 with path.open('rb') as src,destination.open('r+b') as out:
  assert src.read(8)==MAGIC;header=json.loads(src.read(struct.unpack('<I',src.read(4))[0]));assert header['target_sha256']==entry['sha256']
  previous=-1
  for _ in range(header['records']):
   off,size,stored=struct.unpack('<QII',src.read(16));assert off>previous and 0<size<=header['block_size'] and off+size<=header['size'];previous=off
   raw=zlib.decompress(src.read(stored));assert len(raw)==size;out.seek(off);out.write(raw)
  assert not src.read(1);out.truncate(header['size'])
 assert digest(destination)==entry['sha256'],'Reconstructed target SHA-256 differs'
def restore(key,destination):
 meta=json.loads((HERE/'manifest.json').read_text());entries=meta['targets'];assert key in entries
 destination=Path(destination).resolve();assert not destination.exists(),'Refusing to overwrite an existing file'
 destination.parent.mkdir(parents=True,exist_ok=True)
 chain=[];at=key
 while entries[at]['type']=='delta':chain.insert(0,entries[at]);at=entries[at]['base']
 base=entries[at];source=HERE/base['file'];assert digest(source)==base['packed_sha256'],'Compressed base hash mismatch'
 dec=zlib.decompressobj();total=0
 with source.open('rb') as src,destination.open('xb') as out:
  while raw:=src.read(1024*1024):
   data=dec.decompress(raw);out.write(data);total+=len(data)
  data=dec.flush();out.write(data);total+=len(data)
 assert dec.eof and total==base['size'] and digest(destination)==base['sha256'],'Base restoration failed'
 for entry in chain:apply_delta(destination,entry)
 assert digest(destination)==entries[key]['sha256']
 return dict(key=key,output=str(destination),sha256=entries[key]['sha256'],size=destination.stat().st_size,passed=True)
if __name__=='__main__':
 p=argparse.ArgumentParser(description=__doc__);p.add_argument('key',help='list, v12, v21, v22, v25, or disk-v19-seed');p.add_argument('--output',type=Path);a=p.parse_args()
 if a.key=='list':print(json.dumps(json.loads((HERE/'manifest.json').read_text()),indent=2))
 else:
  assert a.output,'--output is required';print(json.dumps(restore(a.key,a.output),indent=2))
