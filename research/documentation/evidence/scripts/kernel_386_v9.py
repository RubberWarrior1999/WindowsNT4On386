"""v8 plus all eleven exact CSRSRV inline Interlocked instruction sites."""
import copy,hashlib,json
import kernel_386_v8 as v8
v3=v8.v3;v2=v8.v2;core=v8.core
import pefile
ROOT=v8.ROOT;OUT=ROOT/'kernel-386-v9';OUT.mkdir(exist_ok=True)
data=(ROOT/'reports/winsrv-analysis/csrsrv.dll').read_bytes()
CSR_SHA='ca2014c1c0ba745e65e95611de98fea17ce26f5c54e3719c646c0114d8413f57'
assert hashlib.sha256(data).hexdigest()==CSR_SHA
p=pefile.PE(data=data)
assert p.OPTIONAL_HEADER.ImageBase==0x5ff90000
assert p.OPTIONAL_HEADER.CheckSum==p.generate_checksum()
CSR_ITEMS,bad=core.collect(p)
assert not bad and {x['rva'] for x in CSR_ITEMS}=={
 0x2179,0x21c6,0x21da,0x2211,0x2225,0x22ee,0x2302,0x248b,0x2568,0x2702,0x2835}
assert all(x['bytes']=='f00fc101' and x['op']=='xadd' for x in CSR_ITEMS)
for item in CSR_ITEMS:item.update(image_base=0x5ff90000,module='csrsrv.dll')
v3.USER_ITEMS=copy.deepcopy(v3.USER_ITEMS)+CSR_ITEMS
assert len(v3.USER_ITEMS)==30
def main():
 v8.OUT=OUT;v8.main()
 for name in v2.CONFIGS:
  path=OUT/(name+'.manifest.json');m=json.loads(path.read_text())
  m.update(csrsrv_sha256=CSR_SHA,csrsrv_base=0x5ff90000,csrsrv_items=CSR_ITEMS)
  m['scope']+=' CSRSRV has eleven exact inline LOCK XADD sites, with the established user page, byte, address, flag and native paging guards.'
  path.write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
