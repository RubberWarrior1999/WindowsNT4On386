"""v7 plus dynamically validated WIN32K XADD and BSWAP instruction sites."""
import hashlib,json,re
import kernel_386_v7 as v7
v6=v7.v6;v4=v7.v4;v3=v4.v3;v2=v7.v2;core=v7.core
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
ROOT=v7.ROOT;OUT=ROOT/'kernel-386-v8';OUT.mkdir(exist_ok=True)
WIN_SHA='fbf1f0aa232f44ffd4c0a1631e35c0dd02112d977e308920b0cf0d1a7499f6be'
data=(ROOT/'reports/installed-boot/disk.img-win32k.sys').read_bytes()
assert hashlib.sha256(data).hexdigest()==WIN_SHA
win=pefile.PE(data=data);assert win.OPTIONAL_HEADER.CheckSum==win.generate_checksum()
WIN_ITEMS,bad=core.collect(win);assert not bad and len(WIN_ITEMS)==12
assert all(x['op'] in ['xadd','cmpxchg'] for x in WIN_ITEMS)
BSWAP=[]
cs=Cs(CS_ARCH_X86,CS_MODE_32);cs.skipdata=True
for sec in win.sections:
 if sec.Characteristics&0x20000000:
  for i in cs.disasm(sec.get_data(),sec.VirtualAddress):
   if i.mnemonic=='bswap':
    assert i.size==2 and i.op_str in core.REG
    BSWAP.append(dict(rva=i.address,size=i.size,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,op='bswap',dest_register=i.op_str))
assert {(x['rva'],x['bytes']) for x in BSWAP}=={(0x40e78,'0fc8'),(0x40e7a,'0fca'),(0x40e9b,'0fc8')}
original=v7.previous_asm
def combined_asm(p,rva,items):
 asm=original(p,rva,items)
 needle='driver_found: cmp word ptr [edi+0x2c],16; jne original; '
 assert needle in asm
 routing=(f'driver_found: cmp dword ptr [edi+0x40],{win.OPTIONAL_HEADER.CheckSum}; je win32k_found; '
          'ntfs_found: cmp word ptr [edi+0x2c],16; jne original; ')
 asm=asm.replace(needle,routing,1)
 lookup=['win32k_found: cmp word ptr [edi+0x2c],20; jne original; mov esi,[edi+0x30]']
 for off in range(0,20,4):
  word=int.from_bytes('win32k.sys'.encode('utf-16le')[off:off+4],'little')
  lookup.append(f'mov edx,[esi+{off}]; or edx,0x00200020; cmp edx,{word}; jne original')
 body='\n'.join(v3.original_asm(p,rva,WIN_ITEMS).splitlines()[5:-1])
 body=re.sub(r'\b(h|ram|failed|flags)(\d+)\b',r'win32k_\1\2',body)
 assert 'jmp original\nwin32k_h0:' in body
 body=body.replace('jmp original\nwin32k_h0:','jmp win32k_bswap_lookup\nwin32k_h0:',1)
 swaps=['win32k_bswap_lookup:']
 for k,x in enumerate(BSWAP):swaps.append(f'cmp eax,{x["rva"]}; je win32k_swap{k}')
 swaps.append('jmp original')
 for k,x in enumerate(BSWAP):
  off=core.REG[x['dest_register']];opcode=int.from_bytes(bytes.fromhex(x['bytes']),'little')
  swaps.append(f'win32k_swap{k}: mov esi,[ebp+0x68]; cmp word ptr [esi],{opcode}; jne original; '
   f'mov eax,[ebp+{off}]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+{off}],eax; '
   f'add dword ptr [ebp+0x68],2; jmp {core.RETURN}')
 return asm.replace('\noriginal: ','\n'+'\n'.join(lookup)+'\n'+body+'\n'+'\n'.join(swaps)+'\noriginal: ',1)
def main():
 v7.previous_asm=combined_asm;v7.EXTRA_DRIVER_ITEMS=WIN_ITEMS
 v7.OUT=OUT;v7.main()
 for name in v2.CONFIGS:
  path=OUT/(name+'.manifest.json');m=json.loads(path.read_text())
  m.update(win32k_items=WIN_ITEMS+BSWAP,win32k_sha256=WIN_SHA,
   win32k_checksum=win.OPTIONAL_HEADER.CheckSum,win32k_size=win.OPTIONAL_HEADER.SizeOfImage)
  m['scope']+=' WIN32K has twelve exact XADD/CMPXCHG and three BSWAP sites, dynamically checked by module name, size range, checksum, RVA and bytes.'
  path.write_text(json.dumps(m,indent=2))
if __name__=='__main__':main()
