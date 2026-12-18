"""Read-only DLL census. A matching opcode core need not be an instruction."""
from astra import *
from delta_reader_v57 import DeltaDisk,DeltaFAT16
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import collections,re
NAMES='ntdll kernel32 user32 gdi32 advapi32 rpcrt4 ole32 comctl32 msvcrt'.split()
CP=ROOT/read(prev.OUT/'parent-resumption.json')['latest_working_disk_checkpoint']
META=PARENT/'atomic-kernel-TF386-r1/reports/run/result.json'
def disk():
    assert sha(CP)==read(prev.OUT/'parent-resumption.json')['latest_working_disk_checkpoint_sha256']
    return DeltaFAT16(DeltaDisk(CP,'disk-cas-lab.img'))
def digest(raw):return hashlib.sha256(raw).hexdigest()
def exports(im):
    return {x.name.decode('latin1'):x.address for x in getattr(getattr(im,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if x.name and not x.forwarder}
def sections(im):
    for sec in im.sections:
        if sec.Characteristics&0x20000000:
            lo=sec.VirtualAddress
            yield lo,lo+min(sec.SizeOfRawData,sec.Misc_VirtualSize or sec.SizeOfRawData)
def cfg(im,data,spans,sites):
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    valid=lambda x:any(l<=x<h for l,h in spans)
    seen={};owners={};indirect=0;cuts=0
    symbols=exports(im)
    anchors=[(im.OPTIONAL_HEADER.AddressOfEntryPoint,'Entry')]+[(a,n) for n,a in symbols.items()]
    base=im.OPTIONAL_HEADER.ImageBase
    other=[(struct.unpack_from('<I',data,v.rva)[0]-base,'HIGHLOW') for b in getattr(im,'DIRECTORY_ENTRY_BASERELOC',[])for v in b.entries if v.type==3 and v.rva+4<=len(data)]
    for tier,roots in [('export_or_entry',anchors),('relocated_pointer',other)]:
        q=collections.deque((a,n,())for a,n in roots if valid(a))
        while q:
            at,name,edges=q.popleft()
            if at in seen:continue
            while valid(at) and at not in seen:
                i=next(md.disasm_lite(data[at:at+15],at,count=1),None)
                if i is None:cuts+=1;break
                _,sz,m,s=i
                seen[at]=(sz,m,s)
                for k in range(at,at+sz):
                    if k in sites:
                        owners.setdefault(k,[]).append(dict(tier=tier,root=name,at=at,op=m+' '+s,bytes=data[at:at+sz].hex(),tail_branches=list(edges[-6:])))
                if m.startswith(('ret','iret','int3','hlt','ud2','ljmp')):break
                if m.startswith(('j','loop')) or m=='call':
                    if s.startswith('0x'):
                        dst=int(s,16)
                        if valid(dst):q.append((dst,name,(*edges[-5:],(at,dst))))
                    else:indirect+=1
                    if m=='jmp':break
                at+=sz
    return dict(decoded=len(seen),indirect=indirect,cuts=cuts),owners
def screen(path,raw,deep,cap,loaded):
    im=pe(raw)
    try:
        data=im.get_memory_mapped_image();spans=list(sections(im));base=im.OPTIONAL_HEADER.ImageBase
        symbols=exports(im)
        ims=[(b.dll.decode('latin1'),e.name.decode('latin1'),e.address-base)for b in getattr(im,'DIRECTORY_ENTRY_IMPORT',[])for e in b.imports if e.name and b'interlocked' in e.name.lower()]
        atom={n:a for n,a in symbols.items() if 'interlocked' in n.lower()}
        sites={};md=Cs(CS_ARCH_X86,CS_MODE_32)
        for lo,hi in spans:
            for match in re.finditer(rb'\x0f[\xb0\xb1\xc0\xc1\xc7]',data[lo:hi]):
                a=lo+match.start()
                i=next(md.disasm(data[a:a+15],a,count=1),None)
                if i and i.mnemonic in ('xadd','cmpxchg','cmpxchg8b') and a+i.size<=hi:
                    sites[a]=dict(core=a,asm=i.mnemonic+' '+i.op_str,core_bytes=i.bytes.hex(),preceding=data[a-4:a].hex())
        result=dict(path=path,sha256=digest(raw),length=len(raw),image_size=im.OPTIONAL_HEADER.SizeOfImage,base=base,machine=im.FILE_HEADER.Machine,subsystem=im.OPTIONAL_HEADER.Subsystem,entry=im.OPTIONAL_HEADER.AddressOfEntryPoint,code_bytes=sum(h-l for l,h in spans),export_count=len(symbols),named=atom,imports=ims,sites=list(sites.values()),focus=deep)
        if deep or sites:
            meta,owners=cfg(im,data,spans,sites)
            result['graph']=meta
            for a,row in sites.items():
                row['owners']=owners.get(a,[])
                good=next((e for e in row['owners'] if e['op'].removeprefix('lock ').split()[0] in ['xadd','cmpxchg','cmpxchg8b']),None)
                row['class_']=good['tier'] if good else 'inside_other_instruction' if row['owners'] else 'unresolved'
                row['start']=good['at'] if good else a
                row['following']=data[a+len(bytes.fromhex(row['core_bytes'])):a+len(bytes.fromhex(row['core_bytes']))+16].hex()
        if deep or atom or sites:
            groups=collections.defaultdict(list)
            for m in loaded:
                if m['module'].upper()!=path.rsplit('/',1)[1] or m['SizeOfImage']!=im.OPTIONAL_HEADER.SizeOfImage:continue
                groups[m['base']].append(m)
            result['mapped_instances']=sum(map(len,groups.values()))
            result['resident']=[]
            for addr,rows in groups.items():
                clone=pe(raw)
                if addr!=base:clone.relocate_image(addr)
                checks=[(k,v,16)for k,v in atom.items()]+[('core',s['start'],s['core']-s['start']+len(bytes.fromhex(s['core_bytes']))) for s in sites.values()]
                for kind,at,length in checks:
                    onfile=clone.get_data(at,length)
                    bybytes=collections.defaultdict(list)
                    for m in rows:
                        try:val=cap.read(addr+at,length,m['CR3']).hex()
                        except(ValueError,struct.error):val='absent'
                        bybytes[val].append([m['process'],m['CR3']])
                    result['resident'].append(dict(kind=kind,at=at,base=addr,file=onfile.hex(),bybytes=bybytes))
                clone.close()
        return result
    finally:im.close()
def main():
    guard('edition-scan',240)
    meta=read(META);cap=Resident.__new__(Resident);cap.data=META.with_name('guest-ram.bin').read_bytes()
    assert digest(cap.data)==meta['ram_sha256']
    fs=disk();dl=[];errors=[]
    try:
        items=[x for x in fs.files if x.upper().endswith('.DLL') and x.upper().startswith('/WINNT/SYSTEM32/') and x.count('/')==3]
        for idx,path in enumerate(items):
            if idx%50==0:guard('dll '+str(idx),60)
            raw=fs.content(path)
            if len(raw)<64 or raw[:2]!=b'MZ' or raw[int.from_bytes(raw[60:64],'little'):][:4]!=b'PE\0\0':
                errors.append(dict(path=path,reason='not PE',sha256=digest(raw)));continue
            dl.append(screen(path,raw,path.split('/')[-1].lower()[:-4] in NAMES,cap,meta['all_process_modules']))
    finally:fs.close()
    assert len(dl)+len(errors)==len(items)
    emit('dll.json',dict(time=utcnow(),source=sha(Path(__file__)),checkpoint=sha(CP),disk=fs.disk.row['sha256'],meta=sha(META),ram=meta['ram_sha256'],focus=NAMES,all_files=len(items),rows=dl,rejected=errors,scope='System32 DLL, no subdirs, includes native/kernel candidates. Coarse path tiers overapproximate execution. IAT and unresolved computed transfers not followed. Instance match by name + image size, relocated bytes compared separately.'))
    print(len(dl),len(errors),sum(len(r['sites']) for r in dl))
    for r in dl:
        if r['focus']:print(r['path'],len(r['named']),len(r['imports']),len(r['sites']),collections.Counter(x['class_']for x in r['sites']),r['mapped_instances'])
if __name__=='__main__':main()
