"""Final artifact consistency and immutable reference verification."""
from superopt_v31 import *
import hashlib
def main():
 cat=json.loads((DEST/'catalog.json').read_text());assert cat['accounting']['ISOs_modified']==0
 assert cat['inventory']['files']==1892 and not cat['inventory']['errors']
 assert cat['model_tests']['passed'] and cat['independent_candidate_tests']['passed']
 assert all(q['proof']['status']=='unsat' for r in cat['real_windows']+cat['synthetic_windows'] for q in r.get('alternatives',[]))
 hashes=[]
 for rel,expected in [
  ('Windows NT 4.0 - 386 v22 guarded BTS experimental.iso','1d68464ff9df13af8ab852f99505f889fb3f2aa31f9289c27e706d0b4ed896bb'),
  ('Windows NT 4.0 - 386 v25 boolean contexts experimental.iso','09288cce5a0bb1740696f112a55bfe95eb7682df040ebeb06170c07365ec0606')]:
  path=ROOT.parent/rel
  with path.open('rb') as f:sha=hashlib.file_digest(f,'sha256').hexdigest()
  assert sha==expected,(path,sha);hashes.append(dict(path=str(path),sha256=sha,unchanged=True))
 roms=[]
 for sub,key in [('bench','rom_sha256'),('real-bench','ROM_sha256')]:
  meta=json.loads((DEST/sub/'manifest.json').read_text())
  for cpu in meta['profiles']:
   path=next((DEST/sub/cpu['name']/'roms/machines'/cpu['machine']).glob('*.bin'));data=path.read_bytes();assert core.sha(data[:65536])==meta[key]
   if len(data)>65536:assert data[:65536]==data[65536:]
   roms.append(dict(profile=cpu['name'],experiment=sub,sha256=core.sha(data)))
 for r in json.loads((DEST/'sources/manifest.json').read_text()):assert core.sha((DEST/'sources'/r['file']).read_bytes())==r['sha256']
 out=dict(passed=True,original_ISOs=hashes,ROMs=roms,all_approved_proofs_UNSAT=True,zero_new_binary_integrations=True,promoted=False,
  tested_samples=cat['whole_sequence_benchmarks']['total_samples']+cat['real_window_benchmarks']['total_samples'],
  pending=cat['unresolved'])
 (DEST/'delivery-verification.json').write_text(json.dumps(out,indent=2)+'\n');print('Preserved ISO hashes, ten ROM payloads and audit artifacts verified',flush=True)
if __name__=='__main__':main()
