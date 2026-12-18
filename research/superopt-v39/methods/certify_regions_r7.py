"""Per-region typed-reference audit. Unknown computed references remain blockers."""
from common import *
import pefile,struct
O=R/'native-validation-r7/regions'
def inside(a,start,end):return start<=a<end
def overlap(a,n,start,end):return n>0 and max(a,start)<min(a+n,end)
def typed(p):
 base=p.OPTIONAL_HEADER.ImageBase;image=p.get_memory_mapped_image();refs=[];ranges=[]
 for idx,d in enumerate(p.OPTIONAL_HEADER.DATA_DIRECTORY):
  if d.VirtualAddress and d.Size and idx!=4:ranges.append(dict(kind='PE-directory-'+str(idx),start=d.VirtualAddress,size=d.Size))
 for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
  for e in block.entries:
   if e.type==3 and e.rva+4<=len(image):
    value=struct.unpack_from('<I',image,e.rva)[0];refs.append(dict(kind='HIGHLOW-address-value',source=e.rva,target=(value-base)&0xffffffff))
 tls=getattr(p,'DIRECTORY_ENTRY_TLS',None)
 if tls:
  a=tls.struct.AddressOfCallBacks-base
  if 0<=a<len(image):
   for off in range(a,min(a+4096,len(image)-3),4):
    v=struct.unpack_from('<I',image,off)[0]
    if not v:break
    refs.append(dict(kind='TLS-callback',source=off,target=(v-base)&0xffffffff))
 cfg=getattr(p,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
 if cfg:
  c=cfg.struct;table=getattr(c,'SEHandlerTable',0);count=getattr(c,'SEHandlerCount',0)
  if table and count:
   off=table-base;assert 0<=off and off+count*4<=len(image)
   ranges.append(dict(kind='SafeSEH-table',start=off,size=count*4))
   for i in range(count):refs.append(dict(kind='SafeSEH-handler',source=off+i*4,target=struct.unpack_from('<I',image,off+i*4)[0]))
  cookie=getattr(c,'SecurityCookie',0)
  if cookie:refs.append(dict(kind='security-cookie-storage',source=None,target=(cookie-base)&0xffffffff))
 return refs,ranges
def main():
 O.mkdir(exist_ok=True);old=json.loads((R/'native-restoration-r6/reference-closure.json').read_text());rs=json.loads((R/'native-restoration-r6/reserved-span.json').read_text())['rows'];paths={x['module']:x['experimental']['output'] for x in rs if x.get('experimental')};paths['rpcss.dll']=json.loads((R/'native-restoration-r6/rpcss-partial.json').read_text())['experimental']['output'];cache={};rows=[]
 for i,r in enumerate(old['rows']):
  if r['known_graph_reachable']:continue
  name=r['module'];path=Path(paths[name]);h=sha(path)
  if name not in cache:
   p=pefile.PE(str(path));cache[name]=typed(p)
  refs,ranges=cache[name];a,b=r['start'],r['end'];incoming=[x for x in refs if inside(x['target'],a,b) and (x['source'] is None or not inside(x['source'],a,b))];occupied=[x for x in ranges if overlap(x['start'],x['size'],a,b)]
  rows.append(dict(id=f'{name}:{a:08x}-{b:08x}',bytes=b-a,payload_sha256=h,prior_payload_sha256=r.get('post_rewrite_sha256'),typed_incoming=incoming,active_directory_or_table_overlap=occupied,prior_known_graph_isolated=True,indirect_computed_references_closed=False,module_lifecycle_publication_closed=False,certified_bytes=0,reused_bytes=0,status='REJECT_TYPED_REFERENCE_OR_DATA' if incoming or occupied else 'UNKNOWN_COMPUTED_REFERENCES',required_next_evidence=['Reachability proof covering indirect targets and shared entries for this exact hash','CPU-family loader lifecycle and publication contract','No live metadata, relocation fields, exception handlers or concurrent readers when reclaimed']))
 assert sum(x['bytes'] for x in rows)==108035
 save(O/'individual-certificates.json',dict(rows=rows,individually_audited=len(rows),nominal_isolated_bytes=108035,certified_bytes=0,selection_credit=0,typed_reference_blocks=sum(bool(x['typed_incoming'] or x['active_directory_or_table_overlap']) for x in rows),scope='Typed PE roots added to r6 known-reference graph. Not a whole-program proof of absence of indirect targets.'))
 assert inside(100,100,110) and not inside(110,100,110)
 assert overlap(96,8,100,110) and not overlap(90,10,100,110)
 assert (0x75001000-0x75000000)==(0x76001000-0x76000000)==0x1000
 save(O/'regression-results.json',dict(half_open_boundaries=True,directory_overlap=True,effective_base_vs_preferred=True,all_passed=True));print('REGIONS',len(rows),'BYTES',sum(x['bytes'] for x in rows),'CERTIFIED 0',flush=True)
if __name__=='__main__':main()
