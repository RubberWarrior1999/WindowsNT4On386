"""Same conservative metadata fences, lazy Capstone detail for full-CD proofs."""
from arithmetic_v23 import *
from static_386_plan import metadata_ranges
class LazyInstructions:
    def __init__(self,p,ins):
        self.p=p;self.ins=ins;self.cache={};self.md=Cs(CS_ARCH_X86,CS_MODE_32);self.md.detail=True
    def __contains__(self,key):return key in self.ins
    def __getitem__(self,key):
        if key not in self.cache:self.cache[key]=next(self.md.disasm(self.p.get_data(key,self.ins[key][0]),key))
        return self.cache[key]
    def get(self,key,default=None):return self[key] if key in self else default


def decode_lite(data):
    p=pefile.PE(data=data);md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True;ranges=metadata_ranges(p);ins={};protected={p.OPTIONAL_HEADER.AddressOfEntryPoint};roots=set(protected)
    for sec in p.sections:
        if sec.Characteristics&0x20000000:
            for a,n,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
                if m=='.byte' or any(a<end and a+n>start for start,end,_ in ranges):continue
                ins[a]=(n,m,o)
                if m.startswith('j') or m.startswith('loop') or m=='call':
                    try:protected.add(int(o,16))
                    except ValueError:pass
    if hasattr(p,'DIRECTORY_ENTRY_EXPORT'):
        roots.update(s.address for s in p.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder);protected|=roots
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for r in block.entries:
            if r.type==3:
                value=int.from_bytes(p.get_data(r.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                if value in ins:roots.add(value);protected.add(value)
    reach=set();todo=list(roots)
    while todo:
        a=todo.pop()
        if a in reach or a not in ins:continue
        reach.add(a);n,m,o=ins[a]
        if m.startswith('ret') or m in ['iret','iretd','int','int3','hlt','ud2']:continue
        branch=m.startswith('j') or m.startswith('loop')
        if m!='jmp':todo.append(a+n)
        if branch or m=='call':
            try:todo.append(int(o,16))
            except ValueError:pass
    return p,LazyInstructions(p,ins),protected,reach
