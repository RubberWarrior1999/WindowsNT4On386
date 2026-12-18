"""Experimental zero-growth graphics revision. Never overwrite retained releases.

Only producer-owned private BSWAP bodies and the producer's terminal alignment
gap are allocated. Unknown module padding and legacy kernel exception ranges
are deliberately excluded. Native >=486 operation paths keep their old bodies.
"""
from second_pass_v23 import *
import hashlib
DEST=ROOT/'optimization-v24/no-growth-graphics'
KEYS=['up-win32k.sys','win32k.sys','vga.dll']

def relocations(p):
    return {e.rva for b in p.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}

def finish(data,p,entry,fixups):
    # Do not let pefile reserialize the old parsed relocation structures over
    # the newly rebuilt table; only headers/sections are serialized here.
    q=pefile.PE(data=bytes(data),fast_load=True);q.OPTIONAL_HEADER.AddressOfEntryPoint=entry
    fixes=sorted(relocations(p)|set(fixups));pages=collections.defaultdict(list)
    for r in fixes:pages[r&~4095].append(0x3000|(r&4095))
    blob=bytearray()
    for page,values in sorted(pages.items()):
        if len(values)%2:values.append(0)
        blob+=struct.pack('<II',page,8+2*len(values))+struct.pack('<'+'H'*len(values),*values)
    dd=q.OPTIONAL_HEADER.DATA_DIRECTORY[5];section=q.get_section_by_rva(dd.VirtualAddress)
    assert dd.VirtualAddress==section.VirtualAddress and len(blob)<=section.SizeOfRawData
    assert not any(section.get_data()[dd.Size:]),'Unexpected owned data after relocation directory'
    off=section.PointerToRawData
    q.set_bytes_at_offset(off,bytes(blob)+bytes(section.SizeOfRawData-len(blob)));dd.Size=len(blob)
    q.OPTIONAL_HEADER.CheckSum=q.generate_checksum();result=q.write()
    assert len(result)==len(data) and relocations(pefile.PE(data=result))==set(fixes)
    return result

def build(key):
    source=(OUT/'source'/key).read_bytes();p=pefile.PE(data=source);m=json.loads(META[key].read_text());image=bytearray(source)
    ops={o['rva']:o for o in m['operations'] if o['operation']=='bswap'}
    pairs=PAIRS if key=='vga.dll' else [(0x40e78,0x40e7a)]
    pairs=dict(pairs);holes=[];allocations=[];edits=[];fixups=[]
    def write(at,code,kind):
        off=p.get_offset_from_rva(at);assert len(code)>0
        image[off:off+len(code)]=code
        edits.append(dict(rva=at,end_rva=at+len(code),bytes=len(code),kind=kind,original=p.get_data(at,len(code)).hex(),replacement=code.hex(),file_offset=off))
    for r,op in ops.items():
        at=compatible(p,op);item=next(x for x in m['items'] if x['rva']==r);reg=item['dest_register'];assert reg in ['eax','edx']
        def swap(reg):
            lo,hi={'eax':('al','ah'),'edx':('dl','dh')}[reg]
            return f'pushfd;cli;xchg {lo},{hi};ror {reg},16;xchg {lo},{hi};popfd;'
        if r in pairs:
            second=ops[pairs[r]];tail=second['stub_rva']+second['stub_size']
            between='.byte 15,165,194;' if key=='vga.dll' else ''
            code=core.assemble(swap('eax')+between+swap('edx')+f'jmp {tail}',at)
        else:code=core.assemble(swap(reg)+f'jmp {op["stub_rva"]+op["stub_size"]}',at)
        end=op['native_rva']-2;assert len(code)<end-at
        write(at,code,'shortened private compatible body'+(' / fused pair' if r in pairs else ''))
        holes.append(dict(start_rva=at+len(code),end_rva=end,bytes=end-at-len(code),owner_start=at,owner_end=end,source_rva=r,kind='private BSWAP body tail'))
    bysource={h['source_rva']:h for h in holes}
    def place(h,asm,name):
        at=h['start_rva'];code=core.assemble(asm,at);assert len(code)<=h['bytes'],(key,name,len(code),h)
        write(at,code,name);allocations.append(dict(start_rva=at,end_rva=at+len(code),bytes=len(code),kind=name));return at
    def place_data(h,blob,name):
        assert len(blob)<=h['bytes'];write(h['start_rva'],blob,name);allocations.append(dict(start_rva=h['start_rva'],end_rva=h['start_rva']+len(blob),bytes=len(blob),kind=name));return h['start_rva']
    base=p.OPTIONAL_HEADER.ImageBase;original_entry=p.OPTIONAL_HEADER.AddressOfEntryPoint
    if 'win32k' in key:
        bm=json.loads((ROOT/'cas-folds-v22'/('win32k-up.json' if key.startswith('up-') else 'win32k-mp.json')).read_text())
        dis=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(bm['stub_rva'],bm['stub_size']),bm['stub_rva']));n=next(n for n,x in enumerate(dis) if x.mnemonic in ['je','jz']);guard=dis[n-2].address
        gap=bm['stub_rva']+bm['stub_size'];end=p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress
        assert gap==0x1283a3 and end==0x1283c0 and p.get_data(gap,end-gap)==bytes(end-gap)
        holes.append(dict(start_rva=gap,end_rva=end,bytes=end-gap,owner_start=gap,owner_end=end,source_rva=None,kind='producer final alignment gap'))
        slot=(gap+3)&~3;entry=slot+4;cpu=m['helpers']['I386StaticCpuCompatible']
        a,b,c=[bysource[x]['start_rva'] for x in [0x40e78,0x40e7a,0x40e9b]];done=c+18
        place(bysource[0x40e78],f'pushfd;push edx;mov edx,[ebx+{cpu}];call edx;jmp {b}','initializer part A')
        place(bysource[0x40e7a],f'xchg [ebx+{slot}],edx;test eax,eax;jz {done};cli;lea edx,[ebx+{guard}];mov [edx+2],eax;jmp {c}','initializer part B')
        place(bysource[0x40e9b],'mov word ptr [edx],0xc0c7;mov word ptr [edx+8],0x808d;mov dword ptr [edx+10],0;pop edx;popfd;ret','initializer part C')
        write(slot,bytes(4),'aligned local resolved-CPU slot');allocations.append(dict(start_rva=slot,end_rva=slot+4,bytes=4,kind='shared data: resolved CPU pointer'))
        code=core.assemble(f'pushad;mov ebx,{base};call {a};popad;jmp {original_entry}',entry);assert len(code)==17 and entry+len(code)<=end
        write(entry,code,'PE initialization entry');allocations.append(dict(start_rva=entry,end_rva=entry+len(code),bytes=len(code),kind='PE initialization entry'));fixups.append(entry+2)
        # The same FF /2 memory-call encoding and the same final kernel target
        # are used on native CPUs. Only the local data slot changes location.
        assert p.get_data(guard,2)==b'\xff\x93';write(guard+2,struct.pack('<I',slot),'native guard selects resolved local slot')
        details=dict(entry_rva=entry,original_entry_rva=original_entry,guard_rva=guard,slot_rva=slot,cpu_iat_rva=cpu,guard_386_bytes='c7c00100000085c08d8000000000',initialization_only_pointer_publication=True)
    else:
        # A split initialization routine occupies the independently certified
        # compatible-body tails. It is never called by a graphics operation.
        hs=bysource;addr=lambda r:hs[r]['start_rva'];a=addr(0x7e26);b=addr(0x7e2f);exit=addr(0x8f21);c=addr(0x8f26);d=addr(0x8f34);e=addr(0x8f39)
        x=addr(0x8f47);y=addr(0x8f60);z=addr(0x8f76);table=addr(0x8f97)
        stubs=sorted(o['stub_rva'] for o in ops.values());deltas=[stubs[n+1]-stubs[n] for n in range(len(stubs)-1)]+[0];assert max(deltas)<256
        place_data(hs[0x8f97],struct.pack('<I',stubs[0])+bytes(deltas),'selector delta table')
        v=m['helpers']['via_win32k'];cpu=m['helpers']['I386StaticCpuCompatible']
        place(hs[0x7e26],f'pushfd;pushad;mov ebx,{base};mov eax,[ebx+{v["anchor_iat_rva"]}];jmp {b}','PE initialization entry');entry=a;fixups.append(a+3)
        place(hs[0x7e2f],f'sub eax,{v["anchor_export_rva"]};mov edx,eax;call dword ptr [eax+{cpu}];test eax,eax;jz {exit};jmp {c}','CPU admission once at module initialization')
        place(hs[0x8f21],f'popad;popfd;jmp {original_entry}','initializer exit')
        place(hs[0x8f26],f'cli;lea esi,[ebx+{table}];mov edi,[esi];add edi,ebx;add esi,4;mov ecx,13;jmp {d}','selector table setup')
        place(hs[0x8f34],f'mov dword ptr [edi],0x000020e9;jmp {e}','publish 386 entry jump')
        place(hs[0x8f39],f'movzx eax,byte ptr [esi];inc esi;add edi,eax;dec ecx;jnz {d};jmp {x}','advance selector delta table')
        # WIN32K is a permanent dependency of VGA. Resolve it via the existing
        # import anchor, and only change signatures owned by this producer.
        # This removes selectors at load time, not at each BSWAP operation.
        place(hs[0x8f47],f'lea edx,[edx+0x127d73];cmp dword ptr [edx],0x00e8609c;jne {y};mov dword ptr [edx],0x000015e9;jmp {y}','initialize first WIN32K selector')
        place(hs[0x8f60],f'add edx,77;cmp dword ptr [edx],0x00e8609c;jne skip;mov dword ptr [edx],0x000015e9;skip:jmp {z}','initialize second WIN32K selector')
        place(hs[0x8f76],f'add edx,80;cmp dword ptr [edx],0x00e8609c;jne skip;mov dword ptr [edx],0x000015e9;skip:jmp {exit}','initialize third WIN32K selector')
        details=dict(entry_rva=entry,original_entry_rva=original_entry,selector_stubs=stubs,win32k_selector_stubs=[0x127d73,0x127dc0,0x127e10],table_rva=table,initialization_only_dependency_patch=True)
    # Certificate over old references: an allocation is restricted to the dead
    # tail of a generated straight-line private body (or terminal producer gap).
    # A raw pointer, relocation, export or direct branch from any other owner
    # into such a tail rejects the entire build. Computed transfers in original
    # unrelated code are NOT treated as global proof of arbitrary code caves.
    census=json.loads((ROOT/'reserved-space-v24'/(key+'.json')).read_text());external=[];literal_coincidences=[]
    _,decoded,_,_=decode_lite(source)
    for h in holes:
        for category in ['direct_references','absolute_immediate_references','relocated_pointers','raw_RVA_VA_literals']:
            for r in census[category]:
                if h['start_rva']<=r['to_rva']<h['end_rva'] and not any(o['owner_start']<=r['from_rva']<o['owner_end'] for o in holes):
                    # An unaligned four-byte substring inside a decoded near
                    # relative Jcc is not an address field. Its actual transfer
                    # target is covered independently by the direct census.
                    matches=[decoded[a] for a in range(r['from_rva']-5,r['from_rva']+1) if a in decoded and a<=r['from_rva'] and r['from_rva']+4<=a+decoded[a].size]
                    if category=='raw_RVA_VA_literals' and len(matches)==1 and matches[0].bytes[:2] in [bytes([15,x]) for x in range(128,144)]:
                        i=matches[0];assert i.operands[0].type==X86_OP_IMM and not any(o['start_rva']<=i.operands[0].imm<o['end_rva'] for o in holes)
                        literal_coincidences.append(dict(reference=r,instruction_rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,actual_target=i.operands[0].imm));continue
                    external.append(dict(region=h,category=category,reference=r))
        for symbol in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols:
            assert not h['start_rva']<=symbol.address<h['end_rva']
        assert not any(h['start_rva']<=r<h['end_rva'] for r in relocations(p))
    assert not external,(key,external)
    for op in m['operations']:
        at=op['native_rva']-2;end=op['stub_rva']+op['stub_size'];off=p.get_offset_from_rva(at)
        assert image[off:off+end-at]==p.get_data(at,end-at),(key,op)
    output=finish(image,p,entry,fixups);q=pefile.PE(data=output)
    assert q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
    for h in holes:
        h['reused_bytes']=sum(max(0,min(h['end_rva'],v['end_rva'])-max(h['start_rva'],v['start_rva'])) for v in allocations)
        h['remaining_bytes']=h['bytes']-h['reused_bytes'];assert h['remaining_bytes']>=0
    report=dict(module=key,source_sha256=core.sha(source),output_sha256=core.sha(output),source_bytes=len(source),output_bytes=len(output),file_growth=0,original_entry_rva=original_entry,details=details,holes=holes,allocations=allocations,edits=edits,new_HIGHLOW_rvas=fixups,
        recovered_private_body_bytes=sum(h['bytes'] for h in holes if h['source_rva'] is not None),alignment_gap_bytes=sum(h['bytes'] for h in holes if h['source_rva'] is None),reused_bytes=sum(x['bytes'] for x in allocations),remaining_bytes=sum(h['remaining_bytes'] for h in holes),all_known_external_references_into_allocations=external,proved_relative_Jcc_substring_coincidences=literal_coincidences,
        reference_scope='Closed producer-owned private-body entries and the producer terminal alignment gap. All recorded direct/absolute/relocated/raw references and exports checked. Arbitrary original module computed targets remain unresolved and authorize no other reuse.',native_operation_bodies_byte_identical=True,load_time_only_dispatch_selection=True,operation_time_new_selectors=0,production_installed=False)
    (DEST/key).write_bytes(output);(DEST/(key+'.json')).write_text(json.dumps(report,indent=2)+'\n');return report

def main():
    DEST.mkdir(parents=True,exist_ok=True);rows=[build(key) for key in KEYS]
    report=dict(modules=rows,experimental=True,previous_releases_untouched=True,file_growth=0,recovered_private_body_bytes=sum(x['recovered_private_body_bytes'] for x in rows),alignment_gap_bytes=sum(x['alignment_gap_bytes'] for x in rows),reused_bytes=sum(x['reused_bytes'] for x in rows),remaining_bytes=sum(x['remaining_bytes'] for x in rows))
    (DEST/'manifest.json').write_text(json.dumps(report,indent=2)+'\n');print({k:v for k,v in report.items() if k!='modules'},flush=True)

if __name__=='__main__':main()
