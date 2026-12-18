"""Exact NT4 disk recovery, standard library only. Never overwrites images."""
from pathlib import Path
import argparse,hashlib,json,shutil,struct,zlib
HERE=Path(__file__).resolve().parent
ROOT=HERE.parent.parent
MAGIC=b'NT4DSK1\0'
END=(1<<64)-1

def sha(path):
    with Path(path).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()

def read(path):return json.loads(Path(path).read_text(encoding='utf-8-sig'))

def restore(entry,destination):
    dest=Path(destination).resolve();assert not dest.exists(),('Refusing overwrite',dest)
    base=(ROOT/entry['base']).resolve();assert base.is_relative_to(ROOT) and sha(base)==entry['base_sha256']
    dest.parent.mkdir(parents=True,exist_ok=True)
    # Exclusive creation also protects against a destination appearing after the check.
    with base.open('rb') as source,dest.open('xb') as out:shutil.copyfileobj(source,out,1<<20)
    if entry['kind']=='delta':
        capsule=(HERE/entry['capsule']).resolve();assert capsule.is_relative_to(HERE) and sha(capsule)==entry['capsule_sha256']
        with capsule.open('rb') as source,dest.open('r+b') as out:
            assert source.read(8)==MAGIC
            header=read_header(source)
            assert header=={k:entry[k] for k in ['size','sha256','base_sha256','block_size']}
            previous=-1;count=0
            while True:
                record=source.read(16);assert len(record)==16
                offset,size,packed=struct.unpack('<QII',record)
                if offset==END:
                    assert size==packed==0 and not source.read(1);break
                assert previous<offset and offset%entry['block_size']==0 and 0<size<=entry['block_size'] and offset+size<=entry['size'] and 0<packed<=entry['block_size']+1024
                data=zlib.decompress(source.read(packed));assert len(data)==size
                out.seek(offset);out.write(data);previous=offset;count+=1
            assert count==entry['changed_blocks'];out.truncate(entry['size'])
    assert dest.stat().st_size==entry['size'] and sha(dest)==entry['sha256'],('Round-trip failed',entry['key'])
    return dict(key=entry['key'],output=str(dest),sha256=entry['sha256'],size=entry['size'],passed=True)

def read_header(source):
    raw=source.read(4);assert len(raw)==4;n=struct.unpack('<I',raw)[0];assert 0<n<4096
    return json.loads(source.read(n))

def main():
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('action',choices=['list','restore','restore-vm']);parser.add_argument('key',nargs='?');parser.add_argument('--output',type=Path);args=parser.parse_args();manifest=read(HERE/'manifest.json')
    if args.action=='list':
        print(json.dumps([dict(key=r['key'],case=r['case'],sha256=r['sha256'])for r in manifest['entries']],indent=2));return
    if args.action=='restore':
        assert args.output is not None;entry=next(r for r in manifest['entries']if r['key']==args.key);print(json.dumps(restore(entry,args.output),indent=2));return
    selected=[r for r in manifest['entries']if r['case']==args.key];assert selected,('Unknown case',args.key)
    targets=[(r,ROOT/r['original_relative_path'])for r in selected];assert all(not p.exists() for r,p in targets),'Restore-vm refuses to overwrite any existing disk'
    print(json.dumps([restore(r,p)for r,p in targets],indent=2))

if __name__=='__main__':main()
