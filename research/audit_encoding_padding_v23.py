"""Reclaim known artificial padding without moving a faulting operation.

This is ADD -> equivalent ADD, not a new kernel XADD fold. Ring-0 permissions
and COW behavior therefore remain exactly the current v22 behavior. Original
LOCK-prefix-table bytes and already relocated unchanged fields are not written.
"""
from equivalent_encoding_v23 import *
from second_pass_v23 import records
from arithmetic_lite_v23 import decode_lite
ENC=OUT/'encodings'


def relocations(p,start,size):
    return [r.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for r in b.entries if r.type==3 and start<=r.rva<start+size]


def translated_relocations(p,start,old,new):
    positions=[]
    for fix in relocations(p,start,len(old.bytes)):
        offset=fix-start
        if old.disp_size==4 and offset==old.disp_offset and new.disp_size==4:positions.append(new.disp_offset)
        elif old.imm_size==4 and offset==old.imm_offset and new.imm_size==4:positions.append(new.imm_offset)
        else:raise ValueError('Relocation does not exactly cover an unchanged-width operand')
    return positions


def main():
    ENC.mkdir(exist_ok=True);inventory=json.loads((OUT/'exhaustive/inventory.json').read_text());known={x['sha256']:x for x in inventory['modules']};sources=[]
    for mf in sorted((ROOT/'kernel-386-v20').glob('*.static.json')):
        m=json.loads(mf.read_text());name=m['name']
        if not m.get('direct_optimizations'):continue
        if name=='win32k.sys':key='up-win32k.sys';data=(OUT/'source'/key).read_bytes()
        elif name in ['ntoskrnl.exe','ntkrnlmp.exe']:key=name;data=(OUT/'source'/key).read_bytes()
        else:
            key=name;data=(ROOT/'kernel-386-v20'/name).read_bytes();assert core.sha(data) in known,(key,'not current ISO')
            (OUT/'source'/key).write_bytes(data)
        sources.append((key,data,m))
    mm=json.loads((ROOT/'reports/iso-v21/mp-modules/win32k.sys.static.json').read_text());sources.append(('win32k.sys',(OUT/'source/win32k.sys').read_bytes(),mm))
    rows=[];patches=[];extra=[]
    for key,data,m in sources:
        p,d,protected,reach=decode_lite(data);targets=[]
        for x in m['direct_optimizations']:
            at=x['rva'];expected=bytes.fromhex(x['new_bytes']);actual=p.get_data(at,len(expected));r=dict(module=key,rva=at,source_sha256=core.sha(data),old_bytes=actual.hex(),original_site_size=len(expected))
            if actual!=expected:
                r.update(status='rejected',reason='Later revision changed this slot; keep it untouched.');rows.append(r);continue
            # Later versions also NOP out a dead INC/MOV immediately after the
            # replacement. Its documented bytes can fund a longer useful EA.
            for dead in sorted(x.get('removed_dead_instructions',[]),key=lambda d:d['rva']):
                padding_bytes=bytes.fromhex(dead['new_bytes'])
                if dead['rva']==at+len(actual) and padding_bytes==b'\x90'*len(padding_bytes) and p.get_data(dead['rva'],len(padding_bytes))==padding_bytes:actual+=padding_bytes
            r.update(old_bytes=actual.hex(),original_site_size=len(actual))
            offset=1 if actual[:1]==b'\x90' else 0
            i=instruction(actual[offset:],at+offset)
            if not i or i.mnemonic.removeprefix('lock ') not in ['add','sub','inc','dec','and','or','xor','not','neg','xchg']:
                r.update(status='rejected',reason='Not a supported single native ALU instruction.');rows.append(r);continue
            padding=len(actual)-offset-i.size
            if padding<=0 or actual[offset+i.size:]!=b'\x90'*padding:
                r.update(status='rejected',reason='No known trailing NOP padding in this slot.');rows.append(r);continue
            if any(at+offset<t<at+len(actual) for t in protected) or at>>12!=(at+len(actual)-1)>>12:
                r.update(status='rejected',reason='Shared/interior entry or instruction-fetch page boundary.');rows.append(r);continue
            variants=[v for v in alu_variants(bytes(i.bytes)) if v['size']==len(actual)-offset and not v['added_redundant_segment_prefix']]
            if not variants:
                r.update(status='rejected',reason='No exact-size encoding without a slower redundant prefix; retain padding pending a block-wide reuse.');rows.append(r);continue
            # Prefer explicit disp8=0 to a SIB when both fit; measure both forms.
            v=min(variants,key=lambda v:(not (instruction(bytes.fromhex(v['bytes'])).disp_size==1 and instruction(bytes.fromhex(v['bytes'])).disp==0),v['bytes']))
            new=instruction(bytes.fromhex(v['bytes']),at+offset);fixes=translated_relocations(p,at+offset,i,new)
            old_fix_offsets=[a-(at+offset) for a in relocations(p,at+offset,i.size)]
            moved=[f for f,oldoff in zip(fixes,old_fix_offsets) if f!=oldoff]
            payload=actual[:offset]+bytes.fromhex(v['bytes']);relative_fixes=[offset+f for f in moved]
            pr=records(key,p,at,payload,'EXACT_ALU_PADDING','Use explicit zero displacement/SIB/operand encoding instead of executing a known artificial NOP; memory instruction start and effective segment unchanged.',relative_fixes)
            r.update(status='approved_static',new_bytes=payload.hex(),old_asm=i.mnemonic+' '+i.op_str,new_asm=v['asm'],nop_eliminated=padding,
                     new_relocations=relative_fixes,ea_key=ea_key(i),preserves_lock_prefix_at_runtime=True,
                     original_relocation_positions=old_fix_offsets,new_relocation_positions=fixes,patch_records=pr,
                     cycles_core_386=7 if ea_key(i) else 2,nop_cycles_removed_theoretical=3*padding,decoder_cost_measured=False)
            rows.append(r);patches+=pr;targets.append(at)
        extra.append(dict(module=key,sha256=core.sha(data),size=len(data),target_sites=targets))
        print(key,'known padding candidates',sum(r['module']==key for r in rows),'approved',len(targets),flush=True)
    result=dict(sites=rows,patch_records=patches,sources=extra,nop_eliminated=sum(r.get('nop_eliminated',0) for r in rows),
        approved_sites=sum(r['status']=='approved_static' for r in rows),new_xadd_semantics_assumed=False,
        limits='Same native operation before/after; no changed register-output or kernel page-permission assumptions are introduced. Decoder/prefetch cost must be measured before release. Artificial padding provenance comes from the retained patch manifests, not arbitrary driver timing NOPs.')
    (ENC/'padding-audit.json').write_text(json.dumps(result,indent=2)+'\n')


if __name__=='__main__':main()
