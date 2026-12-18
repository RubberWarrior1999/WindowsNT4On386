"""v4 plus the installed uniprocessor NTDLL's two non-LOCK CMPXCHG sites."""
import copy,hashlib,json
import kernel_386_v4 as v4
import kernel_386_v3 as v3
import kernel_386_v2 as v2
import kernel_stage1 as core
import pefile
ROOT=v4.ROOT;OUT=ROOT/'kernel-386-v5';OUT.mkdir(exist_ok=True)
INSTALLED_NTDLL_SHA='192cafb0f6035e79fac17794783898aac52752964b9bccb99097bb7fc68d4239'
installed_data=(ROOT/'reports/installed-boot/disk.img-ntdll.dll').read_bytes()
assert hashlib.sha256(installed_data).hexdigest()==INSTALLED_NTDLL_SHA
installed=pefile.PE(data=installed_data)
assert installed.OPTIONAL_HEADER.ImageBase==v3.NTBASE
assert installed.OPTIONAL_HEADER.CheckSum==installed.generate_checksum()
variants,rejected=core.collect(installed)
assert not rejected and len(variants)==7
old=copy.deepcopy(v3.USER_ITEMS)
new=[copy.deepcopy(x) for x in variants if x['rva'] not in {i['rva'] for i in old}]
assert {(x['rva'],x['bytes']) for x in new}=={(0x768e,'0fb14a04'),(0x7717,'0fb15104')}
for x in new:
 original=next(i for i in old if i['rva']==x['rva']-1)
 assert original['bytes']=='f0'+x['bytes'] and original['size']==x['size']+1
 assert installed.get_data(x['rva']-1,1)==b'\x90'
v3.USER_ITEMS=sorted(old+new,key=lambda x:x['rva'])
assert len(v3.USER_ITEMS)==9
def main():
 v4.OUT=OUT;v4.main()
 for name in v2.CONFIGS:
  p=OUT/(name+'.manifest.json');m=json.loads(p.read_text())
  m['installed_ntdll_sha256']=INSTALLED_NTDLL_SHA
  m['added_user_rvas']=[x['rva'] for x in new]
  m['scope']='One 386 CPU: original kernel operations, nine exact NTDLL atomic instruction forms covering CD and installed uniprocessor variants, native COW/paging retries, and 62 dynamically located NTFS XADD sites. Exact byte and page-permission guards retained.'
  p.write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
