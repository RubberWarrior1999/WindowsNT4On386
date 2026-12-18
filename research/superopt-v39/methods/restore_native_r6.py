"""Non-destructive 486-native restoration and fixed-budget relocation rebuild."""
from common import *
import pefile,struct,collections
import pe_reloc_reuse_r6 as E
P=R/'native-restoration-r6'
DELTAS=[0,0x10000,-0x10000,0x130000,-0x130000,0x2000000,-0x2000000]

def image_at(raw,delta):
    pe=pefile.PE(data=raw,fast_load=True)
    pe.parse_data_directories(directories=[5])
    new=pe.OPTIONAL_HEADER.ImageBase+delta
    E.require(0<=new and new+pe.OPTIONAL_HEADER.SizeOfImage<=0x100000000,'Invalid load base')
    pe.relocate_image(new)
    return pe,pe.get_memory_mapped_image()

def independent_mapped(raw,delta):
    pe=pefile.PE(data=raw,fast_load=True);iv=E.inventory(pe,raw)
    mapped=bytearray(pe.get_memory_mapped_image())
    for at in iv['HIGHLOW']:
        v=struct.unpack_from('<I',mapped,at)[0];struct.pack_into('<I',mapped,at,(v+delta)&0xffffffff)
    # The mapped PE header retains the preferred ImageBase; loader actual base
    # is separate state. pefile changes its Python header object, not mapped data.
    return bytes(mapped)

def main():
    P.mkdir(exist_ok=True);root=P/'payloads';root.mkdir(exist_ok=True)
    old=json.loads((R/'cx8-priority-r5/native-payloads.json').read_text())
    native={m['name']:m for m in json.loads((R/'loader-integration-r5/kernel-manifest.json').read_text())['native_user_modules']}
    rows=[]
    for r in old['rows']:
        m=native[r['module']];src=Path(r['source']);orig=Path(m['source_path']);raw=src.read_bytes();original=orig.read_bytes()
        E.require(sha(src)==r['source_sha256'] and sha(orig)==r['original_native_sha256'],'Source hash changed')
        row=dict(module=r['module'],source=str(src),source_sha256=sha(src),native_source=str(orig),native_sha256=sha(orig),was_in_156_blocked=bool(r['blockers']),installed=False)
        try:
            pe=pefile.PE(data=raw,fast_load=True);op=pefile.PE(data=original,fast_load=True);iv=E.inventory(pe,raw);nv=E.inventory(op,original)
            E.require(pe.OPTIONAL_HEADER.ImageBase==op.OPTIONAL_HEADER.ImageBase,'Different native preferred base')
            patches=[];remove=set();add=set();native_set=set(nv['HIGHLOW']);old_set=set(iv['HIGHLOW'])
            for p in r['patches']:
                start=p['rva'];replacement=bytes.fromhex(p['replacement']);end=start+len(replacement)
                E.require(op.get_data(start,len(replacement))==replacement,'Restored bytes differ from native image')
                want={a for a in native_set if a<end and start<a+4};have={a for a in old_set if a<end and start<a+4}
                E.require(all(start<=a and a+4<=end for a in want|have),'Partial field at restoration boundary')
                E.require(want=={a for a,t in p['required_relocations'] if t==3},'Manifest/native relocations disagree')
                remove|=have-want;add|=want-have
                patches.append(dict(rva=start,old=bytes.fromhex(p['expected']),new=replacement))
            proposal=E.plan(iv,remove,add,native_set)
            row.update(inventory=iv,assignment={k:v for k,v in proposal.items() if k!='rebuilt'},pending_native_HIGHLOW=len(add),restore_windows=r['patches'])
            E.require(proposal['repack_feasible'],'Insufficient total fixed directory budget')
            repack=not proposal['same_page_feasible'];candidate,allowed=E.apply(pe,raw,iv,proposal,patches,repack)
            pp=pefile.PE(data=bytes(candidate),fast_load=True);co=pp.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',candidate,co,pp.generate_checksum());allowed.update(range(co,co+4));candidate=bytes(candidate)
            cp=pefile.PE(data=candidate,fast_load=True);cv=E.inventory(cp,candidate)
            E.require(cp.verify_checksum() and len(candidate)==len(raw),'Size/checksum changed incorrectly')
            E.require(set(cv['HIGHLOW'])==set(proposal['desired_HIGHLOW']),'Output relocation set mismatch')
            E.require(all(i in allowed for i,(a,b) in enumerate(zip(raw,candidate)) if a!=b),'Undeclared byte modification')
            E.require([(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData) for s in pe.sections]==[(s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData) for s in cp.sections],'Section layout changed')
            checks=[]
            for delta in DELTAS:
                actual,am=image_at(candidate,delta);np,nm=image_at(original,delta)
                E.require(am==independent_mapped(candidate,delta),'Independent complete mapped image mismatch')
                for patch in patches:
                    a=patch['rva'];b=a+len(patch['new']);E.require(am[a:b]==nm[a:b],'Loaded window differs from native')
                # Explicitly distinguish whole-image difference from restored-window equality.
                ndiff=sum(a!=b for a,b in zip(am,nm))+abs(len(am)-len(nm))
                checks.append(dict(delta=delta,loaded_base=actual.OPTIONAL_HEADER.ImageBase,whole_candidate_matches_independent_mapping=True,native_windows_equal=len(patches),whole_native_image_equal=am==nm,native_image_difference_bytes=ndiff))
            dst=root/r['module'].upper();E.require(not dst.exists(),'Do not overwrite an earlier revision');dst.write_bytes(candidate)
            row.update(output=str(dst),output_sha256=sha(dst),mode='repack_fixed_directory' if repack else 'same_page_ABSOLUTE',restored_sites=len(patches),relocations_added=len(add),relocations_removed=len(remove),validation=checks,structural_and_mapping_validation=True,
                limitations=['Not Windows execution/load certification','No publication before identity guards and every loader path are validated','Repacked metadata needs exclusion of non-loader consumers depending on internal relocation-table positions','Reference closure of obsolete code remains separate'])
        except E.RelocError as ex:row['blocked']=str(ex)
        E.require(sha(src)==r['source_sha256'] and sha(orig)==r['original_native_sha256'],'Source mutated')
        rows.append(row);print(r['module'],row.get('mode',row.get('blocked')),flush=True)
    summary=dict(modules=len(rows),initially_blocked=sum(r['was_in_156_blocked'] for r in rows),generated=sum('output' in r for r in rows),blocked=sum('blocked' in r for r in rows),same_page=sum(r.get('mode')=='same_page_ABSOLUTE' for r in rows),repacked=sum(r.get('mode')=='repack_fixed_directory' for r in rows),restored_sites=sum(r.get('restored_sites',0) for r in rows),relocations_added=sum(r.get('relocations_added',0) for r in rows),ABSOLUTE_available=sum(r.get('inventory',{}).get('ABSOLUTE',0) for r in rows),installed=0,ISO_changed=False)
    save(P/'relocation-restoration.json',dict(summary=summary,rows=rows,source_specification='https://learn.microsoft.com/en-us/windows/win32/debug/pe-format'))
    print(summary,flush=True)
if __name__=='__main__':main()
