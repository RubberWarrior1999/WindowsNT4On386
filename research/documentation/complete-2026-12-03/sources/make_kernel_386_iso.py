"""Append patched kernels without rebuilding or changing NT4's boot image.
Update both ISO9660 and Joliet aliases and volume lengths. Preserve source ISO.
"""
from pathlib import Path
import sys,io,struct,json,hashlib,shutil
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pycdlib
VERSION='v12' if '--v12' in sys.argv else 'v11' if '--v11' in sys.argv else 'v10' if '--v10' in sys.argv else 'v9' if '--v9' in sys.argv else 'v8' if '--v8' in sys.argv else 'v7' if '--v7' in sys.argv else 'v6' if '--v6' in sys.argv else 'v5' if '--v5' in sys.argv else 'v4' if '--v4' in sys.argv else 'v3b' if '--v3b' in sys.argv else 'v3' if '--v3' in sys.argv else 'v2'
SRC=ROOT.parent/('Windows NT 4.0 - 386 kernel v11 experimental.iso' if VERSION=='v12' else 'Windows NT 4.0 - 386 kernel v10 experimental.iso' if VERSION=='v11' else 'Windows NT 4.0 - 386 kernel v9 experimental.iso' if VERSION=='v10' else 'Windows NT 4.0 - 386 kernel v8 experimental.iso' if VERSION=='v9' else 'Windows NT 4.0 - 386 kernel v7 experimental.iso' if VERSION=='v8' else 'Windows NT 4.0 - 386 kernel v6 experimental.iso' if VERSION=='v7' else 'Windows NT 4.0 - 386 kernel v5 experimental.iso' if VERSION=='v6' else 'Windows NT 4.0 - 386 kernel v4b experimental.iso' if VERSION=='v5' else 'Windows NT 4.0 - 386 installer experimental.iso')
KERNEL_DIR=ROOT/('kernel-386-'+VERSION)
DST=ROOT.parent/(f'Windows NT 4.0 - 386 kernel {VERSION} experimental.iso' if VERSION in ['v3','v3b','v4','v5','v6','v7','v8','v9','v10','v11','v12'] else 'Windows NT 4.0 - 386 kernel v2c experimental.iso' if '--before-reloc' in sys.argv else 'Windows NT 4.0 - 386 kernel v2b experimental.iso' if '--retained' in sys.argv else 'Windows NT 4.0 - 386 kernel v2 experimental.iso')
def sha(path):
 with path.open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def records(cd,name):
 result=[]
 for key in ['iso_path','joliet_path']:
  rec=cd.get_record(**{key:'/I386/'+name.upper()});parent=rec.parent
  with SRC.open('rb') as f:f.seek(parent.extent_location()*2048);data=f.read(parent.data_length)
  offsets=[];off=0
  while off<len(data):
   size=data[off]
   if not size:off=(off//2048+1)*2048;continue
   identifier=data[off+33:off+33+data[off+32]]
   if identifier==rec.file_identifier():offsets.append(parent.extent_location()*2048+off)
   off+=size
  assert len(offsets)==1,offsets
  result.append((offsets[0],rec.extent_location(),rec.data_length))
 return result
def main():
 assert not DST.exists(),'Refusing to overwrite existing ISO'
 assert sha(SRC)==('f71d0633b553c3089321b2cefa0b52088c82ca7db650d673b34917b94075aca1' if VERSION=='v12' else '6f3cab26b328cc6fa188ff40b247df4c854416774e02f54468e894040dc3a20c' if VERSION=='v11' else '9f162d3cee484c2d1a023492fc54c21fdc083d12742b75590a700ab45d469530' if VERSION=='v10' else 'f5d4b9789a99d31fd6685a9a520caf8091c0f44d5da2e020c630aa6cca5a13e1' if VERSION=='v9' else 'a682e26041ae4b26243798047160368b21405fc42289d1d7a5927b1e01de3d89' if VERSION=='v8' else 'f1d82af89b245446ce8121515b4f185b5065f35511d374f91079c0a5c4d14aa0' if VERSION=='v7' else '1c41b299b42db6e751ffcd505588e70aaae684253ae65adc80a8f50af457ad8d' if VERSION=='v6' else 'b69c19aa0e0bac7192097cd932e39fb2d0dfa7addc6e6a60cb8002482b141d10' if VERSION=='v5' else '2cb29b7df10fd6d48049b8efbd0d1087b5697094d22f84eaa0f6a4f9c3a9cc3c')
 tests=json.loads((ROOT/('reports/kernel-386-'+VERSION+'-tests.json')).read_text())
 assert len(tests)==2 and all(x['passed'] for x in tests)
 if VERSION in ['v6','v7','v8','v9','v10','v11','v12']:
  functions=json.loads((ROOT/f'reports/kernel-386-{VERSION}-interlocked-tests.json').read_text())
  assert len(functions)==2 and all(x['passed'] for x in functions)
 if VERSION in ['v10','v11','v12']:
  cow=json.loads((ROOT/f'reports/kernel-386-{VERSION}-cow-tests.json').read_text())
  assert len(cow)==2 and all(x['passed'] for x in cow)
 cd=pycdlib.PyCdlib();cd.open(str(SRC));patches=[]
 boot=cd.eltorito_boot_catalog.initial_entry
 boot_params=[boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.sector_count,boot.load_rba]
 for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
  m=json.loads((KERNEL_DIR/(name+'.manifest.json')).read_text())
  content=(KERNEL_DIR/name).read_bytes();assert hashlib.sha256(content).hexdigest()==m['output_sha256']
  source=io.BytesIO();cd.get_file_from_iso_fp(source,iso_path='/I386/'+name.upper())
  source_sha=json.loads((ROOT/('kernel-386-v11' if VERSION=='v12' else 'kernel-386-v10' if VERSION=='v11' else 'kernel-386-v9' if VERSION=='v10' else 'kernel-386-v8' if VERSION=='v9' else 'kernel-386-v7' if VERSION=='v8' else 'kernel-386-v6' if VERSION=='v7' else 'kernel-386-v5' if VERSION=='v6' else 'kernel-386-v4')/(name+'.manifest.json')).read_text())['output_sha256'] if VERSION in ['v5','v6','v7','v8','v9','v10','v11','v12'] else m['input_sha256']
  assert hashlib.sha256(source.getvalue()).hexdigest()==source_sha
  patches.append((name,content,records(cd,name)))
 cd.close();shutil.copyfile(SRC,DST);report=[]
 with DST.open('r+b') as f:
  f.seek(0,2);assert f.tell()%2048==0
  for name,payload,aliases in patches:
   f.seek(0,2);extent=f.tell()//2048;f.write(payload);f.write(bytes((-len(payload))%2048))
   for at,original_extent,original_length in aliases:
    f.seek(at+2);assert f.read(8)==struct.pack('<I',original_extent)+struct.pack('>I',original_extent)
    f.seek(at+2);f.write(struct.pack('<I',extent)+struct.pack('>I',extent))
    f.seek(at+10);assert f.read(8)==struct.pack('<I',original_length)+struct.pack('>I',original_length)
    f.seek(at+10);f.write(struct.pack('<I',len(payload))+struct.pack('>I',len(payload)))
   report.append({'name':name,'new_extent':extent,'length':len(payload),'directory_offsets':[x[0] for x in aliases]})
  f.seek(0,2);volume=f.tell()//2048
  for sector in range(16,40):
   f.seek(sector*2048);descriptor=f.read(2048)
   assert descriptor[1:6]==b'CD001'
   if descriptor[0]==255:break
   if descriptor[0] in [1,2]:
    f.seek(sector*2048+80);f.write(struct.pack('<I',volume)+struct.pack('>I',volume))
  else:raise AssertionError('No volume descriptor terminator')
 cd=pycdlib.PyCdlib();cd.open(str(DST))
 for name,payload,_ in patches:
  for key in ['iso_path','joliet_path']:
   stream=io.BytesIO();cd.get_file_from_iso_fp(stream,**{key:'/I386/'+name.upper()});assert stream.getvalue()==payload
 boot=cd.eltorito_boot_catalog.initial_entry
 assert boot_params==[boot.boot_indicator,boot.boot_media_type,boot.load_segment,boot.sector_count,boot.load_rba]
 cd.close()
 with SRC.open('rb') as a,DST.open('rb') as b:
  a.seek(boot.load_rba*2048);b.seek(boot.load_rba*2048);assert a.read(boot.sector_count*512)==b.read(boot.sector_count*512)
 result={'source':str(SRC),'output':str(DST),'output_sha256':sha(DST),'kernels':report,
  'iso_joliet_extractions_verified':True,'boot_image_unchanged':True,'semantic_tests':tests}
 (ROOT/('reports/kernel-386-'+VERSION+'-iso.json')).write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
if __name__=='__main__':main()
