"""Generate a source-referenced ISO delta from the two exact qualified images."""
from pathlib import Path
import argparse,hashlib,json,mmap,zipfile,zlib
from nt4iso.engine import BLOCK,identity,digest,sha

def generate(source,target,output,profile):
    source,target,output=map(Path,(source,target,output))
    identity(source,profile['source']);identity(target,profile['target'])
    if output.exists():raise ValueError('The delta output must be new')
    size=profile['source']['bytes'];rows=[];packed=bytearray();index={};copy_blocks=0
    with source.open('rb')as a,target.open('rb')as b,mmap.mmap(a.fileno(),0,access=mmap.ACCESS_READ)as old:
        for at in range(0,size-511,512):
            key=hashlib.blake2b(old[at:at+512],digest_size=16).digest()
            hits=index.get(key)
            if hits is None:index[key]=[at]
            elif len(hits)<2:hits.append(at)
        for at in range(0,profile['target']['bytes'],BLOCK):
            raw=b.read(BLOCK);n=len(raw)
            if at+n<=size and raw==old[at:at+n]:copy_blocks+=1;continue
            default=min(at,size-n)if at<size else (at%(size//BLOCK))*BLOCK
            default=min(default,size-n);candidates={default}
            for offset in (0,4096,16384,32768,49152,65024):
                if offset+512>n:continue
                key=hashlib.blake2b(raw[offset:offset+512],digest_size=16).digest()
                for hit in index.get(key,[]):
                    start=hit-offset
                    if 0<=start<=size-n:candidates.add(start)
            integer=int.from_bytes(raw,'little');best=None
            for start in sorted(candidates):
                xor=(integer^int.from_bytes(old[start:start+n],'little')).to_bytes(n,'little')
                score=len(zlib.compress(xor,1))
                if best is None or score<best[0]:best=(score,start,xor)
            _,start,xor=best;data=zlib.compress(xor,9)
            rows.append(dict(offset=at,bytes=n,source_offset=start,packed_offset=len(packed),packed_bytes=len(data),xor_sha256=sha(xor)))
            packed.extend(data)
    manifest=dict(format='nt4on386-iso-xor-v2',block_bytes=BLOCK,source=profile['source'],target=profile['target'],blocks=rows)
    output.parent.mkdir(parents=True,exist_ok=True)
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_STORED)as z:
        for name,data in [('manifest.json',json.dumps(manifest,separators=(',',':')).encode('utf8')),('delta.bin',packed)]:
            info=zipfile.ZipInfo(name,(2026,12,18,0,0,0));info.external_attr=0o100644<<16;z.writestr(info,data)
    identity(source,profile['source']);identity(target,profile['target'])
    return dict(bytes=output.stat().st_size,sha256=digest(output),resource='resources/nt4-v25.nt4patch',format='nt4on386-iso-xor-v2',changed_blocks=len(rows),unchanged_copy_blocks=copy_blocks,delta_bytes=len(packed),all_changed_blocks_reference_original_bytes=True,zero_filled_base_used=False)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('--source',required=True);p.add_argument('--target',required=True);p.add_argument('--output',required=True);p.add_argument('--update-profile',action='store_true');a=p.parse_args()
    path=Path(__file__).resolve().parent/'profiles/nt4-v25.json';profile=json.loads(path.read_text(encoding='utf8'))
    result=generate(a.source,a.target,a.output,profile)
    if a.update_profile:
        profile['package']={k:result[k]for k in ['bytes','sha256','resource','format']};profile['private_patch_asset']=False;profile['integrated_patch_resource']=True
        path.write_bytes((json.dumps(profile,indent=2,ensure_ascii=False)+'\n').encode('utf8'))
    print(json.dumps(result),flush=True)
