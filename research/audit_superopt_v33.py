"""Focused hot-40 frontier plus bounded local transfer of XP generators."""
from superopt_v33 import *
from safety_superopt_v33 import relocation_plan,diagnostic_regions,diagnostic_gate
from arithmetic_lite_v23 import decode_lite

def main():
    DEST.mkdir(exist_ok=True);hot=[]
    for r in json.loads((ROOT/'superopt-v32/hot-constant-candidates.json').read_text()):
        print('Expand hot window',hex(r['location']),flush=True)
        old=bytes.fromhex(r['old']);v=synthesize33(old,incumbents=[bytes.fromhex(a['new']) for a in r['alternatives']])
        source=ROOT/'maxperf-v30/revision2/profile386/full'/r['module'];data=source.read_bytes();pe=pefile.PE(data=data)
        assert pe.get_data(r['location'],len(old))==old
        # The directly observed instruction window and all v32 variants retained.
        row=dict(r);row.update(v);row.update(profiled_source=str(source),profiled_source_sha256=core.sha(data),
            original_window_length=len(old),code_observed_in_v32=True,source_fixups='PE32 base relocations',references_certified=False)
        decoded={r['location']+i.address:i for i in instructions(old)}
        regions=diagnostic_regions(pe,decoded);row['diagnostic_guard']=diagnostic_gate(r['location'],r['location']+len(old),regions)
        compact=bytes.fromhex('6bc328')+old[5:]
        assert any(a['new']==compact.hex() and a['proof']['proved'] for a in row['alternatives'])
        assert len(old)-len(compact)==2
        for a in row['alternatives']:
            a['loader_analysis']=relocation_plan(pe,r['location'],old,bytes.fromhex(a['new']))
            a['eligible_for_relocated_value']=a['loader_analysis']['parameterized_proof']['proved']
            a['potential_bytes_saved']=len(old)-a['bytes'];a['certified_free_bytes']=0
        hot.append(row)
        print('Proved',len(row['alternatives']),'compact 6bc328 included; rejected',len(row['rejected']),flush=True)
    (DEST/'hot-candidates.json').write_text(json.dumps(hot,indent=2)+'\n')
    transferred=[];inventories=[]
    for path in sorted((ROOT/'arithmetic-v23/source').iterdir()):
        if not path.is_file():continue
        raw=path.read_bytes();pe,d,protected,reach=decode_lite(raw);counts=collections.Counter();picked=collections.Counter();local=[]
        # Cheap family discovery; synthesis budget is explicit and preserves
        # rooted code vs linear-data evidence instead of silently conflating it.
        for at,(size,mn,ops) in sorted(d.ins.items()):
            family='mov-imul' if mn=='mov' else 'partial-mask' if mn in ['shr','shl','sal'] else None
            if not family:continue
            if picked[family]>=2:continue
            seq=[];pc=at
            for _ in range(10):
                if pc!=at and pc in protected:break
                if pc not in d:break
                i=d[pc]
                try:pure(bytes(i.bytes))
                except (ValueError,z.Z3Exception):break
                seq.append(i);pc+=i.size
            if len(seq)<2:continue
            # Do not invoke the hybrid enumerator for corpus discovery.
            if family=='mov-imul' and not any(i.mnemonic=='imul' for i in seq[1:]):continue
            if family=='partial-mask' and seq[1].mnemonic not in ['shl','sal','shr']:continue
            body=b''.join(bytes(i.bytes) for i in seq)
            props={c:w for c,w in proposals33(body).items() if w.startswith('XP r2')}
            if not props:continue
            picked[family]+=1;alternatives=[];rejected=[]
            for code,why in props.items():
                p=proof(body,code);a=dict(new=code.hex(),generator=why,proof=p,bytes_saved=len(body)-len(code),installed=False)
                (alternatives if p['proved'] else rejected).append(a)
            local.append(dict(module=path.name,location=at,source_sha256=core.sha(raw),old=body.hex(),default_mode=32,
                family=family,rooted_decode_evidence=all(i.address in reach for i in seq),references_certified=False,diagnostic_purpose_reviewed=False,
                alternatives=alternatives,rejected=rejected,installed=False))
        transferred+=local;inventories.append(dict(module=path.name,selected_by_family=dict(picked),bounded=True))
        print('XP transfer',path.name,len(local),flush=True)
    (DEST/'transfer-candidates.json').write_text(json.dumps(transferred,indent=2)+'\n')
    (DEST/'transfer-inventory.json').write_text(json.dumps(dict(modules=inventories,max_windows_per_family_module=2,no_offsets_or_CPU_timings_imported=True,production_approved=0),indent=2)+'\n')
if __name__=='__main__':main()
