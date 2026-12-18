"""Create and verify recovery BEFORE deleting any old images. No deletion here."""
from pathlib import Path
import hashlib,json,struct,zlib,sys,importlib.util,time
ROOT=Path(__file__).resolve().parent.parent;OUT=ROOT/'documentation/recovery';BLOCK=65536
def sha(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def compressed(source,dest):
 assert not dest.exists();enc=zlib.compressobj(9);digest=hashlib.sha256()
 with source.open('rb') as src,dest.open('xb') as out:
  while data:=src.read(1024*1024):digest.update(data);out.write(enc.compress(data))
  out.write(enc.flush())
 return dict(type='base',file=dest.name,sha256=digest.hexdigest(),size=source.stat().st_size,packed_sha256=sha(dest),packed_size=dest.stat().st_size,original_path=str(source))
def delta(base,target,dest,basekey):
 assert not dest.exists();records=[];basehash=sha(base);targethash=hashlib.sha256();offset=0
 with base.open('rb') as a,target.open('rb') as b:
  while raw:=b.read(BLOCK):
   targethash.update(raw);old=a.read(len(raw))
   if old!=raw:records.append((offset,len(raw),zlib.compress(raw,9)))
   offset+=len(raw)
 header=dict(base_sha256=basehash,target_sha256=targethash.hexdigest(),size=offset,records=len(records),block_size=BLOCK)
 payload=json.dumps(header,sort_keys=True).encode()
 with dest.open('xb') as out:
  out.write(b'NT4DLT1\0'+struct.pack('<I',len(payload))+payload)
  for off,size,data in records:out.write(struct.pack('<QII',off,size,len(data))+data)
 return dict(type='delta',base=basekey,file=dest.name,base_sha256=basehash,sha256=header['target_sha256'],size=offset,packed_sha256=sha(dest),packed_size=dest.stat().st_size,original_path=str(target),changed_blocks=len(records))
def main():
 OUT.mkdir(exist_ok=True);manifest=OUT/'manifest.json';assert not manifest.exists(),'Preserve existing recovery package; choose a new revision'
 targets={};files=[('v12','Windows NT 4.0 - 386 kernel v12 experimental.iso'),('v21','Windows NT 4.0 - 386 v21 fast CAS experimental.iso'),('v22','Windows NT 4.0 - 386 v22 guarded BTS experimental.iso'),('v25','Windows NT 4.0 - 386 v25 boolean contexts experimental.iso')]
 sources={key:ROOT.parent/name for key,name in files}
 targets['v12']=compressed(sources['v12'],OUT/'base-v12.zlib');print('Compressed independent v12 base',targets['v12']['packed_size'],flush=True)
 for previous,current in [('v12','v21'),('v21','v22'),('v22','v25')]:
  targets[current]=delta(sources[previous],sources[current],OUT/(current+'-from-'+previous+'.nt4delta'),previous);print('Delta',current,targets[current]['packed_size'],flush=True)
 targets['disk-v19-seed']=compressed(ROOT/'vm/original-386/disk-386-v19.img',OUT/'disk-v19-seed.zlib');assert targets['disk-v19-seed']['sha256']=='e40c3155e128259097a2d8e27e683364120760f0a5a887d6efcfc108cf464744'
 data=dict(format='NT4 exact offline recovery 1',targets=targets,source_originals_not_modified=True,base_independent_of_retained_ISO=True,scope='Exact restoration only for the four existing ISOs and the v19 source fixture. Older already-deleted ISOs are not claimed recoverable byte-for-byte.')
 manifest.write_text(json.dumps(data,indent=2)+'\n')
 spec=importlib.util.spec_from_file_location('nt4_restore_media',OUT/'restore_media.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
 work=ROOT/'documentation/recovery-verification';work.mkdir(exist_ok=True);results=[]
 for key in targets:
  path=work/(key+('.img' if key.startswith('disk') else '.iso'));r=m.restore(key,path);assert r['sha256']==sha(Path(targets[key]['original_path']));results.append(r);print('Exact round-trip verified',key,r['sha256'],flush=True)
 report=dict(passed=True,restorations=results,package_bytes=sum(e['packed_size'] for e in targets.values()),retained_ISO_not_required=True,all_originals_unchanged=True)
 (OUT/'verification.json').write_text(json.dumps(report,indent=2)+'\n');print('Recovery package verified',report['package_bytes'],'bytes',flush=True)
if __name__=='__main__':main()
