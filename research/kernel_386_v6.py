"""v5 plus both KERNEL32 variants of the five exported Interlocked primitives."""
import copy,hashlib,json
import kernel_386_v5 as v5
v4=v5.v4;v3=v5.v3;v2=v5.v2;core=v5.core
import pefile
ROOT=v5.ROOT;OUT=ROOT/'kernel-386-v6';OUT.mkdir(exist_ok=True)
KERNEL32_BASE=0x77f00000
VARIANTS={
 'cd':('32c7c5e21d615fd749e936a83c31f7424c4ce8dd3191428d09cd51f9cfefbe47',
       {0x5119:'InterlockedIncrement',0x512d:'InterlockedDecrement',0x5142:'InterlockedExchange',0x5158:'InterlockedCompareExchange',0x5168:'InterlockedExchangeAdd'}),
 'up':('f15536cf2ae195aa8dce8912518a77d6bf993f4bff2ac0cd027f6d0515dc2c9a',
       {0x511a:'InterlockedIncrement',0x512e:'InterlockedDecrement',0x5143:'InterlockedExchange',0x5159:'InterlockedCompareExchange',0x5169:'InterlockedExchangeAdd'})}
ntdll_items=copy.deepcopy(v3.USER_ITEMS);kernel32_items=[]
for variant,(digest,sites) in VARIANTS.items():
 data=(ROOT/f'reports/winsrv-analysis/expanded/kernel32-{variant}.cab').read_bytes()
 assert hashlib.sha256(data).hexdigest()==digest
 p=pefile.PE(data=data)
 assert p.OPTIONAL_HEADER.ImageBase==KERNEL32_BASE
 assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
 exports={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
 assert {name:exports[name] for name in sites.values()}=={'InterlockedIncrement':0x5110,'InterlockedDecrement':0x5124,'InterlockedExchange':0x5138,'InterlockedCompareExchange':0x514c,'InterlockedExchangeAdd':0x5160}
 items,rejected=core.collect(p)
 assert not rejected and {x['rva'] for x in items}==set(sites)
 for x in items:
  x=copy.deepcopy(x);x.update(image_base=KERNEL32_BASE,module='kernel32.dll',function=sites[x['rva']],variant=variant)
  kernel32_items.append(x)
v3.USER_ITEMS=ntdll_items+kernel32_items
assert len(v3.USER_ITEMS)==19
def main():
 v4.OUT=OUT;v4.main()
 for name in v2.CONFIGS:
  path=OUT/(name+'.manifest.json');m=json.loads(path.read_text())
  m.update(installed_ntdll_sha256=v5.INSTALLED_NTDLL_SHA,kernel32_base=KERNEL32_BASE,
   kernel32_variants={k:v[0] for k,v in VARIANTS.items()},kernel32_items=kernel32_items,
   scope='One 386 CPU: kernel, NTFS, nine NTDLL forms and all five KERNEL32 Interlocked exports in CD and installed UP variants. Exact address/byte guards, user page permissions and native COW/paging retries retained.')
  path.write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
