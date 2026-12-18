"""Offline, hash-bound payload experiment. No installed DLL or media writes."""
from selector_audit_v39 import *
import struct,copy,importlib.util,inspect,capstone as cs

DELTAS=[0,0x10000,-0x10000,0x130000,-0x130000,0x2000000,-0x2000000]

def put(path,data):
    path.parent.mkdir(parents=True,exist_ok=True)
    if path.exists():assert path.read_bytes()==data,('immutable collision',str(path))
    else:path.write_bytes(data)

def source():
    inv=json.loads((OUT/'entry-inventory.json').read_text());raw=Path(inv['source']).read_bytes();assert core.sha(raw)==inv['source_sha256']
    pe=pefile.PE(data=raw);pe.parse_data_directories();m=json.loads((ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json').read_text())
    assert pe.OPTIONAL_HEADER.AddressOfEntryPoint==m['entry_rva']
    return inv,raw,pe,m

def relocations(pe):
    return [(e.rva,e.type) for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type]

def mapped(raw,delta):
    p=pefile.PE(data=raw);image=bytearray(p.get_memory_mapped_image());rels=relocations(p)
    assert all(t==3 for a,t in rels), 'unsupported relocation type'
    for a,t in rels:struct.pack_into('<I',image,a,(struct.unpack_from('<I',image,a)[0]+delta)&0xffffffff)
    q=pefile.PE(data=raw);q.relocate_image(q.OPTIONAL_HEADER.ImageBase+delta);expected=q.get_memory_mapped_image()
    assert bytes(image)==expected,('independent relocation mismatch',delta)
    return bytes(image)

def prepare():
    inv,raw,pe,m=source();epoff=pe.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint');ckoff=pe.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');rels=relocations(pe);out=[]
    for name,specialized in [('native-original',False),('prepared-386',True),('prepared-386-plus-noimul',True)]:
        data=bytearray(raw);changes=[]
        for r in inv['rows']:
            a=r['rva'];old=bytes.fromhex(r['original']);new=bytes.fromhex(r['effective']) if specialized else old;off=pe.get_offset_from_rva(a)
            assert data[off:off+len(old)]==old
            overlaps=[(ra,t) for ra,t in rels if ra<a+len(old) and a<ra+4];assert not overlaps,('target fixup requires explicit conversion',a,overlaps)
            data[off:off+len(new)]=new;changes.append(dict(rva=a,offset=off,old=old.hex(),new=new.hex(),relocations_overlapping=overlaps))
        if name.endswith('plus-noimul'):
            at=0x222fc;old=pe.get_data(at,11);new=bytes.fromhex('8d047f01c08d3cbf83c004');proof=Lemmas35().prove(old,new);assert proof['proved']
            assert not any(a<at+11 and at<a+4 for a,t in rels)
            off=pe.get_offset_from_rva(at);data[off:off+11]=new;changes.append(dict(rva=at,offset=off,old=old.hex(),new=new.hex(),proof=proof,relocations_overlapping=[]))
        struct.pack_into('<I',data,epoff,m['original_entry_rva']);struct.pack_into('<I',data,ckoff,0)
        struct.pack_into('<I',data,ckoff,pefile.PE(data=bytes(data)).generate_checksum());data=bytes(data);q=pefile.PE(data=data)
        allowed=set(range(epoff,epoff+4))|set(range(ckoff,ckoff+4))
        for c in changes:allowed.update(range(c['offset'],c['offset']+len(bytes.fromhex(c['old']))))
        diff=[i for i,(a,b) in enumerate(zip(raw,data)) if a!=b];assert len(raw)==len(data) and set(diff)<=allowed
        assert [(s.VirtualAddress,s.PointerToRawData,s.SizeOfRawData,s.Characteristics) for s in pe.sections]==[(s.VirtualAddress,s.PointerToRawData,s.SizeOfRawData,s.Characteristics) for s in q.sections]
        assert relocations(q)==rels and q.OPTIONAL_HEADER.AddressOfEntryPoint==m['original_entry_rva']
        storage=(m['state_rva'],m['entry_rva']+m['stub_size']);assert pe.get_data(*[storage[0],storage[1]-storage[0]])==q.get_data(storage[0],storage[1]-storage[0])
        # Seven independent base mappings, no claim of whole-image vendor equivalence.
        bases=[]
        for delta in DELTAS:
            image=mapped(data,delta);baseline=mapped(raw,delta)
            for r in inv['rows']:
                at=r['rva'];want=bytes.fromhex(r['new'] if specialized else r['old']);assert image[at:at+len(want)]==want
            for c in changes:
                want=bytes.fromhex(c['new']);assert image[c['rva']:c['rva']+len(want)]==want
            assert image[storage[0]:storage[1]]==baseline[storage[0]:storage[1]]
            bases.append(dict(delta=delta,base=pe.OPTIONAL_HEADER.ImageBase+delta,mapped_sha256=core.sha(image),whole_mapper_agreement=True,all_windows_pass=True))
        restore=bytearray(data)
        for i in diff:restore[i]=raw[i]
        assert bytes(restore)==raw
        dest=OUT/'prepared'/f'user32-{name}.candidate.bin';put(dest,data)
        out.append(dict(name=name,path=str(dest),sha256=core.sha(data),source_sha256=core.sha(raw),changed_bytes=len(diff),changes=changes,entrypoint_before=m['entry_rva'],entrypoint_after=m['original_entry_rva'],inverse_restore_sha256=core.sha(restore),base_validations=bases,relocation_directory_unchanged=True,storage_bytes_preserved=storage[1]-storage[0],certified_free_bytes=0,installed=False,load_tested=False,publication_certified=False,production_eligible=False))
    atomic_json(OUT/'prepared-payloads.json',dict(passed=True,scope='offline PE structural and arithmetic experiment only',payloads=out,unknown_CPU_policy='retain source selector image; do not guess a family',loader_contract=['select by validated family/profile before publishing module','validate complete payload identity','preserve imports, relocation, TLS, COW and protection semantics','validate initialization and entrypoint ABI','close all selector-state/table/body readers and lifecycle consumers','independent Windows load and stability validation required'],native_restoration_is_to_pre_selector_entry_not_pristine_vendor=True))
    print('Three non-installed payloads; twenty-one independent relocation mappings; inverse restoration passed',flush=True)

def closure():
    inv,raw,pe,m=source();occ=json.loads((ROOT/'superopt-v38/selector-occupancy.json').read_text());regions=[]
    def region(name,start,size,kind):regions.append(dict(id=name,start=start,end=start+size,kind=kind))
    region('state',m['state_rva'],64,'data')
    for p in occ['table']['pages']:
        region('header-'+hex(p['rva']),p['rva'],12,'data')
        for e in p['entries']:region('record-'+hex(e['rva']),e['record_rva'],24,'data')
    region('padding',m['table_rva']+occ['table']['used_bytes'],8,'padding');region('body',m['entry_rva'],m['stub_size'],'code')
    reference_source=ROOT.parent/'superopt-shared-ssa-v58/reference_closure.py';src=reference_source.read_bytes();put(OUT/'methods/reference_closure_shared.py',src)
    code=src.decode();needle="[(r,None,'helper_entry') for r in starts if code(r)]";assert needle in code
    # Never recursively decode table/state as a function just because its section is executable.
    code=code.replace(needle,"[(r['start'],None,'declared_code_entry') for r in regions if r.get('kind')=='code' and code(r['start'])]")
    scope={};exec(compile(code,'<v39 typed-root adaptation>','exec'),scope);body=pe.get_memory_mapped_image();base=pe.OPTIONAL_HEADER.ImageBase
    scan=scope['scan_pe'](pe,body,base,regions,[r['rva'] for r in inv['rows']],cs);refs=scan['references']
    def emit(at,target,width,kind,evidence):
        for r in regions:
            if target<r['end'] and r['start']<target+width:refs.append(dict(region=r['id'],source_rva=at,start=max(target,r['start']),end=min(target+width,r['end']),type=kind,evidence=evidence))
    emit(None,m['entry_rva'],1,'PE_entrypoint','typed image header root')
    for n,d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if n!=4 and d.VirtualAddress and d.Size:emit(None,d.VirtualAddress,d.Size,'PE_directory_'+str(n),'typed RVA directory; certificate directory is a file offset')
    # Fully scan all byte alignments, treating values as leads, not executable evidence.
    leads=[]
    for off in range(len(raw)-3):
        value=struct.unpack_from('<I',raw,off)[0]
        targets=[value]+([value-base] if value>=base else [])
        for target in targets:
            if not any(r['start']<=target<r['end'] for r in regions):continue
            try:at=pe.get_rva_from_offset(off)
            except Exception:at=None
            leads.append(dict(offset=off,source_rva=at,value=value,target=target))
            # Entry header is modeled explicitly, and changes in the candidate.
            if off!=pe.OPTIONAL_HEADER.get_field_absolute_offset('AddressOfEntryPoint'):emit(at,target,1,'untyped_literal_lead','all byte alignments; not a confirmed consumer')
    # The source manifest is hash-bound. Its base-relative state/table references
    # and parsed linked records remain visible even when local dataflow is unknown.
    md=cs.Cs(cs.CS_ARCH_X86,cs.CS_MODE_32);md.detail=True
    for i in md.disasm(pe.get_data(m['entry_rva'],m['stub_size']),m['entry_rva']):
        for op in i.operands:
            if op.type==cs.x86.X86_OP_MEM and i.reg_name(op.mem.base)=='ebx' and not op.mem.index:emit(i.address,op.mem.disp,1,'manifest_base_relative','validated selector base register; manifest and bytes bound')
    for p in occ['table']['pages']:
        if p['next_page_record']:emit(p['rva']+8,p['next_page_record'],12,'linked_page_header','parsed selector table')
        for e in p['entries']:emit(p['rva'],e['record_rva'],24,'counted_record','parsed page count and stride24')
    tls=getattr(pe,'DIRECTORY_ENTRY_TLS',None)
    if tls:
        t=tls.struct
        for attr in ['StartAddressOfRawData','EndAddressOfRawData','AddressOfIndex','AddressOfCallBacks']:
            val=getattr(t,attr,0)
            if val>=base:emit(None,val-base,1,'TLS_'+attr,'typed TLS metadata')
        at=t.AddressOfCallBacks-base
        if 0<=at<len(body):
            for off in range(at,min(at+4096,len(body)-3),4):
                val=struct.unpack_from('<I',body,off)[0]
                if not val:break
                if val>=base:emit(off,val-base,1,'TLS_callback','typed callback array')
    lc=getattr(pe,'DIRECTORY_ENTRY_LOAD_CONFIG',None)
    if lc:
        for attr in ['SecurityCookie','SEHandlerTable','GuardCFCheckFunctionPointer','GuardCFDispatchFunctionPointer','GuardCFFunctionTable']:
            val=getattr(lc.struct,attr,0)
            if val>=base:emit(None,val-base,1,'load_config_'+attr,'typed load configuration')
        table=getattr(lc.struct,'SEHandlerTable',0)-base;count=getattr(lc.struct,'SEHandlerCount',0)
        if 0<=table and table+count*4<=len(body):
            for n in range(count):emit(table+4*n,struct.unpack_from('<I',body,table+4*n)[0],1,'SafeSEH_handler','typed table RVA')
    def owner(at):return next((r['id'] for r in regions if at is not None and r['start']<=at<r['end']),None)
    def fixedpoint(remove_entry):
        edges=[];roots=set()
        for r in refs:
            if remove_entry and r['type']=='PE_entrypoint':continue
            parent=owner(r['source_rva'])
            if parent is None:roots.add(r['region'])
            elif parent!=r['region']:edges.append((parent,r['region']))
        live=set(roots);rounds=[sorted(live)]
        while True:
            after=live|{b for a,b in edges if a in live}
            if after==live:break
            live=after;rounds.append(sorted(live))
        return dict(external_known_or_possible_roots=sorted(roots),edges=sorted(set(edges)),rounds=rounds,live=sorted(live),isolated_in_known_graph=sorted(set(r['id'] for r in regions)-live),closure_certified=False)
    # No negative dynamic result is elevated into a proof of no future readers.
    result=dict(source_sha256=core.sha(raw),regions=regions,references=refs,literal_leads=leads,recursive_scan=scan,baseline=fixedpoint(False),prepared_all_seven=fixedpoint(True),single_entry_retirement=dict(record_capacity=24,other_consumers=6,body_still_needed=True,certified_bytes=0),potential_joint_capacity=dict(state=64,headers=48,records=168,padding=8,body=392,total=680),blockers=['unresolved indirect destinations','computed reads/copies and code observers beyond finite workload','external/lifetime consumers of selector state and table','exception metadata and initialization/publication lifecycle not fully certified','offline PE candidate not Windows load certificate'],certified_reusable_bytes=0,actual_selector_removed=False,adaptation=dict(source_sha256=core.sha(src),data_regions_never_seeded_as_code=True,XP_certificates_inherited=False))
    atomic_json(OUT/'reference-closure.json',result)
    print('Reference fixed point:',result['baseline']['live'],'->',result['prepared_all_seven']['live'],'; zero certified bytes',flush=True)

if __name__=='__main__':
    import sys
    {'prepare':prepare,'closure':closure}[sys.argv[1]]()
