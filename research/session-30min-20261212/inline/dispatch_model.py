"""Conceptual relocation of nine bytes of old CISC selector overrides to four source bytes.
Only the 386-UP initialization table and checksum differ in the hypothetical PE.
No executable or PE file is written, and no installed image is modified.
"""
from inline_inventory import *
from audit_current_initializers_v58 import parse_table

def digest(b):return hashlib.sha256(b).hexdigest()
def overlay(im,t):
    mem=bytearray(im.get_memory_mapped_image())
    changed=set()
    for row in t['rows']:
        a,n=row['target_RVA'],row['size']
        assert mem[a:a+n].hex()==row['reference']
        assert not changed.intersection(range(a,a+n))
        changed.update(range(a,a+n))
        mem[a:a+n]=bytes.fromhex(row['replacement'])
    return mem

def lock_slots(im):
    va=im.DIRECTORY_ENTRY_LOAD_CONFIG.struct.LockPrefixTable
    assert va==BASE[WIN]+0x1282d4
    slots=struct.unpack('<7I',im.get_data(va-BASE[WIN],28))
    assert not slots[-1]
    return [x-BASE[WIN] for x in slots[:-1]]

def compile_layout(rows,im,old):
    entry=im.OPTIONAL_HEADER.AddressOfEntryPoint
    begin=old['start_RVA']
    assert begin==0x128400 and entry==0x128eb0
    pg={p['page_RVA']:[] for p in old['pages']}
    assert len(pg)==len(old['pages'])==34
    overrides={r['trampoline_RVA']+1:r for r in rows}
    assert len(overrides)==3
    removed=[];added=[]
    for p in old['pages']:
        for n in range(p['count']):
            a=p['header_RVA']+12+24*n
            raw=im.get_data(a,24)
            target,size=struct.unpack_from('<II',raw)
            assert target&~4095==p['page_RVA']
            if target in overrides:
                r=overrides[target]
                assert size==3 and raw[8:11]==bytes.fromhex('e91500') and raw[16:19]==bytes.fromhex('9c60e8')
                assert im.get_data(target-1,1)==b'\x90'
                assert relative(code(raw[8:11]+im.get_data(target+3,2),target)[0])==r['selected_prefix_RVA']
                source=r['window_RVA']; ref=im.get_data(source,5)
                assert ref==jump(source,target-1)
                alt=jump(source,r['selected_prefix_RVA'])
                diff=[i for i,(x,y) in enumerate(zip(ref,alt)) if x!=y]
                assert diff==list(range(1,len(diff)+1))
                nbytes=len(diff)
                new=struct.pack('<II8s8s',source+1,nbytes,alt[1:nbytes+1],ref[1:nbytes+1])
                assert (source+1)&~4095==0xc3000
                added.append((new,dict(source=source,old_jump=ref.hex(),new_jump=alt.hex(),prefix=r['selected_prefix_RVA'],changed_displacement_bytes=nbytes,entries=r['helper_entries'])))
                removed.append(target)
            else:pg[p['page_RVA']].append(raw)
    assert set(removed)==set(overrides)
    pg[0xc3000].extend(b for b,r in added)
    assert len(pg[0xc3000])==6 and len(pg[0x128000])==4
    region=bytearray()
    for i,(page,records) in enumerate(pg.items()):
        assert records
        nxt=begin+len(region)+12+len(records)*24 if i<len(pg)-1 else 0
        region.extend(struct.pack('<III',page,len(records),nxt))
        region.extend(b''.join(records))
    assert begin+len(region)==old['pages'][-1]['record_end_RVA']==entry
    assert not any(f.type and begin-3<=f.rva<entry for b in im.DIRECTORY_ENTRY_BASERELOC for f in b.entries)
    return region,[r for b,r in added],removed

def layout():
    ref=HERE/'top10.json'
    inv=read(ref)
    rows=[r for r in inv['rows'] if r['module']==WIN and r['resident_chain_before_prefix'] and r['resident_chain_before_prefix'][0]=='nop']
    assert [r['rank'] for r in rows]==[4,7,9]
    path=ROOT/'boolean-v25/full/up-win32k.sys'
    meta=read(path.with_name(path.name+'.json'))
    assert sha(path)==meta['output_sha256']=='a17dfa3370fdfdc347a15d8903a901669aed41cd5b59c7e76986771d55f9a5b6'
    original=path.read_bytes();im=pe(original);assert im.verify_checksum()
    base=BASE[WIN]
    assert base==im.OPTIONAL_HEADER.ImageBase==0xa0000000
    old=parse_table(im,meta['table_rva'])
    region,changes,removed=compile_layout(rows,im,old)
    buf=bytearray(original)
    off=im.get_offset_from_rva(old['start_RVA'])
    buf[off:off+len(region)]=region
    check=im.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum')
    struct.pack_into('<I',buf,check,pe(bytes(buf)).generate_checksum())
    alt=pe(bytes(buf))
    assert alt.verify_checksum()
    changed=[i for i,(a,b) in enumerate(zip(original,buf)) if a!=b]
    assert all(off<=i<off+len(region) or check<=i<check+4 for i in changed)
    new=parse_table(alt,meta['table_rva'])
    assert len(old['rows'])==len(new['rows'])==97
    assert len(old['pages'])==len(new['pages'])==34
    assert [p['page_RVA'] for p in old['pages']]==[p['page_RVA'] for p in new['pages']]
    before=overlay(im,old);after=overlay(alt,new)
    active_path,active,manifest=sources(WIN)
    slots=lock_slots(im)
    assert slots==lock_slots(alt)==lock_slots(active)==[e['new_rva'] for e in manifest['lock_prefix_table']]
    assert all(before[s]==after[s]==0x90 for s in slots)
    assert active.OPTIONAL_HEADER.AddressOfEntryPoint==meta['original_entry_rva']
    for r in rows:
        a,z=r['source_span'];t=r['trampoline_RVA'];n=r['trampoline_bytes'];prefix=r['selected_prefix_RVA']
        assert t in slots and t+1 in removed and t+27==prefix
        assert before[a:z].hex()==r['source_disk']==r['source_resident']
        assert digest(before[t:t+n])==r['trampoline_sha256_ram']==r['trampoline_sha256_disk']
        assert before[t:t+6].hex()=='90e915000000'
        assert after[t:t+6].hex()=='909c60e80000'
        assert after[t+4:t+n]==before[t+4:t+n] and after[a:z-5]==before[a:z-5]
        assert relative(code(after[z-5:z],z-5)[0])==prefix
        assert after[prefix:prefix+3].hex()=='9cfa60'
        assert before[t]==after[t]==0x90
    actual={i for i,(x,y) in enumerate(zip(before,after)) if x!=y and not(off<=i<off+len(region) or check<=i<check+4)}
    expected={v for x in removed for v in range(x,x+3)}|{v for c in changes for v in range(c['source']+1,c['source']+1+c['changed_displacement_bytes'])}
    assert actual==expected
    shifted={p['header_RVA'] for p,q in zip(old['pages'],new['pages']) if p['header_RVA']!=q['header_RVA']}
    outside=[]
    for sec in im.sections:
        raw=sec.get_data()
        for i in range(len(raw)-3):
            at=sec.VirtualAddress+i
            if old['start_RVA']<=at<old['pages'][-1]['record_end_RVA']:continue
            d=struct.unpack_from('<I',raw,i)[0]
            if d in shifted or d-base in shifted:outside.append([at,d])
    return rows,before,after,dict(source_sha256=sha(Path(__file__)),input_sha256=sha(ref),guarded_UP_template=str(path.relative_to(ROOT)),template_sha256=sha(path),selected_canonical_sha256=sha(active_path),hypothetical_template_sha256=digest(buf),PE_size=len(buf),checksum_valid=True,checksum_offset=check,checksum_original=im.OPTIONAL_HEADER.CheckSum,checksum_alternative=alt.OPTIONAL_HEADER.CheckSum,table_start_RVA=old['start_RVA'],table_bytes=len(region),stored_table_sha256=digest(region),preselection_instruction_changes=0,changed_PE_bytes_including_checksum=len(changed),lock_slots=slots,group_count=len(new['pages']),record_count=len(new['rows']),group_counts_before_after={'C3000':[3,6],'128000':[7,4]},native_and_preselection_code_identical=True,source_displacements=changes,old_override_addresses_now_original_cpu_checks=removed,selected_different_code_bytes=sorted(actual),shifted_headers=len(shifted),outside_raw_references_to_old_shifted_headers=outside,scope='Only the centralized 386 UP selection of the guarded UP template. The three selected local windows before changing dispatch agree byte-for-byte with the canonical PE and sealed guest RAM. Whole-image equivalence with that older template is not claimed.',limits=['The actual image has a different entry. This is a model for a future guarded build, not a live change, VM test, or installation.','Other entrants to previously redirected trampoline starts would encounter the initial CPU guard. Their closure and code consumers remain open. No MP transfer.','Hardware STEP/RF, exceptions, initialization race and protected deployment remain open. No reusable PE bytes or whole trampoline credited.'])

if __name__=='__main__':
    rows,old,new,report=layout()
    output('dispatch-model.json',report)
    print('Selected:',report['source_displacements'],'Extra references:',report['outside_raw_references_to_old_shifted_headers'],'Changed:',report['changed_PE_bytes_including_checksum'])
