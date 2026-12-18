"""Independent per-entry contracts for all seven USER32 initializer consumers."""
from superopt_v37 import *
OUT=ROOT/'superopt-v39';OUT.mkdir(exist_ok=True)

def inventory():
    source=ROOT/'superopt-v38/loaded-payloads/user32.dll';raw=source.read_bytes();pe,d,protected,reach=decode_lite(raw)
    manifest_path=ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json';m=json.loads(manifest_path.read_text());assert core.sha(raw)==m['output_sha256']
    trace_path=ROOT/'superopt-v38/image-layer-results-r2.json';trace=json.loads(trace_path.read_text());assert trace['passed'];layers={x['rva']:x for x in trace['watched_layers']};cache=Lemmas35();rows=[]
    for h in m['early_rows']:
        at=h['rva'];stop=max(h['flags_proof']['visited_rvas']);end=stop+d[stop].size;old=pe.get_data(at,end-at);new=bytes.fromhex(h['replacement'])+old[h['bytes']:];assert old[:h['bytes']].hex()==h['original'];proof=cache.prove(old,new);assert proof['proved']
        layer=layers[at];variants=list(layer['variants'].values());hits=sum(v['retired'] for v in variants if v['phase']=='compatible' and v['effective']==h['replacement']);assert all(v['effective']==h['replacement'] for v in variants)
        rows.append(dict(module='user32.dll',rva=at,end_rva=end,file_offset=pe.get_offset_from_rva(at),original=h['original'],effective=h['replacement'],old=old.hex(),new=new.hex(),proof=proof,window_instructions=[dict(rva=i.address+at,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str) for i in instructions(old)],source_sha256=core.sha(raw),frequency=hits,frequency_CPU='am386-dx40',frequency_scope='v38-r2 directed workload; entry instruction retired with full three-byte effective attestation',frequency_status='verified-positive' if hits else 'specialized-and-loaded-no-entry-observed',frequency_source=dict(path=str(trace_path),sha256=core.sha(trace_path.read_bytes())),CPU_condition='observed compatible initializer branch; native 486 route retains original; no frequencies inferred for other CPU profiles',conditional_prior_flags_certificate_not_inherited=True,new_whole_window_SMT=True,reference_closure_certified=False,production_eligible=False,already_studied_main_window=at==0x22301))
    atomic_json(OUT/'entry-inventory.json',dict(passed=True,source=str(source),source_sha256=core.sha(raw),rows=rows,selector_manifest_sha256=core.sha(manifest_path.read_bytes()),new_consumers=6,all_consumers=7,ISO_untouched=True))
    atomic_json(OUT/'exact-all-catalog.json',dict(passed=True,rows=[r for r in rows if not r['already_studied_main_window']]))
    methods=OUT/'methods';methods.mkdir(exist_ok=True);xp=ROOT.parent/'486-optimization-lab';names=['restore_native_r6.py','reference_closure_r6.py','certify_regions_r7.py','prepared_payloads_r7.py'];sources=[]
    for name in names:
        data=(xp/name).read_bytes();dst=methods/name
        if dst.exists():assert dst.read_bytes()==data
        else:dst.write_bytes(data)
        sources.append(dict(source=str(xp/name),local_snapshot=str(dst),sha256=core.sha(data),immutable=STORE.publish(data)))
    atomic_json(OUT/'methodology.json',dict(source_project='XP486 / 486-optimization-lab',sources=sources,adaptation=['hash-bound original and effective windows','independent HIGHLOW mapping at seven load bases','fixed-size payloads with explicit changed-byte allowlist','typed references including directories/TLS/relocations/reads/copies','iterative liveness in known graph; unknown indirects remain blockers','per-family fail-closed selection and separate loader publication contract'],offsets_or_certificates_inherited=False,frequency_inherited_from_XP=False))
    print('Seven independent window proofs; six new measured cases',[(hex(r['rva']),r['frequency']) for r in rows],flush=True)
if __name__=='__main__':inventory()
