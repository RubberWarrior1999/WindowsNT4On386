"""Review every inventoried Decrement import against the current v17 images."""
from pathlib import Path
import sys,json,collections,hashlib
from audit_increment_v17 import Flow,proof,flags_dead,pefile,FAT16
from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v18'
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    inventory=json.loads((ROOT/'reports/atomic-folds-study/import-call-sites.json').read_text())
    calls=[x for x in inventory['sites'] if x['api']=='InterlockedDecrement'];assert len(calls)==1065
    OUT.mkdir(exist_ok=True);(OUT/'user-source').mkdir(exist_ok=True)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v17.img');rows=[];modules=[];previous=None
    for guest in sorted({x['guest_path'] for x in calls}):
        data=fs.content(guest);digest=sha(data);name=guest.rsplit('/',1)[1].lower()
        if previous and previous[0]==digest:_,p,f=previous
        else:p=pefile.PE(data=data);f=Flow(p);previous=(digest,p,f)
        target=OUT/'user-source'/name
        if target.exists():assert target.read_bytes()==data
        else:target.write_bytes(data)
        slots={s.address:(d.dll.lower(),s.name) for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        group=[]
        for old in [x for x in calls if x['guest_path']==guest]:
            a=int(old['call_rva'],16);original=bytes.fromhex(next(x['bytes'] for x in old['context'] if int(x['rva'],16)==a))
            i=next(f.md.disasm(p.get_data(a,15),a));size=i.size;raw=p.get_data(a,size);reasons=[]
            row={'module':name,'guest_path':guest,'source_sha256':digest,'rva':a,'rva_hex':hex(a),
                'original_bytes':raw.hex(),'original_size':size,'inventory_source_sha256':old['source_sha256']}
            if raw!=original:reasons.append('source_call_changed_since_inventory')
            direct=(i.mnemonic=='call' and size==6 and raw[:2]==b'\xff\x15' and i.operands[0].type==X86_OP_MEM and not i.operands[0].mem.base and not i.operands[0].mem.index)
            slot=0
            if direct:slot=i.operands[0].mem.disp&0xffffffff
            elif i.mnemonic=='call' and i.operands[0].type==X86_OP_IMM:
                thunk=next(f.md.disasm(p.get_data(i.operands[0].imm&0xffffffff,6),i.operands[0].imm&0xffffffff))
                if thunk.mnemonic=='jmp' and thunk.operands[0].type==X86_OP_MEM:slot=thunk.operands[0].mem.disp&0xffffffff
                reasons.append('relative_import_thunk_not_admitted')
            else:reasons.append('unsupported_call_operand')
            if slots.get(slot)!=(b'kernel32.dll',b'InterlockedDecrement'):reasons.append('not_Kernel32_Decrement_import')
            if not f.ensure(a) or f.lite[a][:2]!=(size,'call'):reasons.append('not_instruction_boundary')
            if f.metadata(a,size):reasons.append('overlaps_metadata')
            edges=[(o,t) for o,t in f.edges if a<t<a+size];pointers=[(o,t) for o,t in f.pointers.items() if a<t<a+size]
            if edges or pointers or any(a<t<a+size for t in f.exports):reasons.append('interior_entry')
            fix=sorted(r for r in f.fixes if a<=r<a+size)
            if direct and fix!=[a+2]:reasons.append('unexpected_relocation_layout')
            reach='entry_export_direct' if a in f.direct else 'address_taken_code_root' if a in f.address_taken else 'unproven'
            if reach=='unproven':reasons.append('no_rooted_code_reachability')
            d=f.cone(a+size);eax=proof(d,a+size,'eax');cf=flags_dead(d,a+size,['CF'])
            if not eax['safe']:reasons.append('EAX_live_or_not_proven_dead')
            if not cf['safe']:reasons.append('CF_live_or_not_proven_dead')
            row.update(iat_rva=slot-p.OPTIONAL_HEADER.ImageBase if slot else None,reachability=reach,
                eax_liveness_proof=eax,cf_liveness_proof=cf,interior_edges=edges,interior_pointers=pointers,
                replaced_relocations=fix,full_image_instruction_count=len(f.lite),verified_data_ranges=f.verified_data,
                context=[(at,*f.lite[at]) for at in sorted(f.lite) if a-16<=at<=a+32],accepted=not reasons,reasons=reasons)
            rows.append(row);group.append(row)
        modules.append({'name':name,'guest_path':guest,'source_sha256':digest,'calls':len(group),'accepted':sum(x['accepted'] for x in group)})
        print(name,len(group),'calls;',sum(x['accepted'] for x in group),'admitted',flush=True)
    fs.close()
    result={'version':'v18','inventoried_call_sites':len(rows),'accepted_path_sites':sum(x['accepted'] for x in rows),
        'retained_original_path_sites':sum(not x['accepted'] for x in rows),'statuses':dict(collections.Counter(r for x in rows for r in x['reasons'])),
        'modules':modules,'sites':rows,'installed':False,
        'method':'Current v17 binary hashes; full-image rooted direct CFG; all-path EAX and CF kills; imports, instruction boundaries, every known interior entry and HIGHLOW operand checked.',
        'limits':'Computed indirect control flow/generated code are not exhaustively resolved. Unknown flow and live return values retain the original call. Equivalence concerns live continuation state, not identical exception PCs.'}
    (ROOT/'reports/kernel-386-v18-decrement-review.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k not in ['sites','modules']},flush=True)
if __name__=='__main__':main()
