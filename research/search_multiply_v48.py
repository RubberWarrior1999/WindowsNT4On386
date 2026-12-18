from v48_common import *
import synth_multiply_v45 as prior

def main():
    engine=prior.engine;engine.OUT=OUT/'SMT-multiply';rows=[]
    for module,at in [('gdi32.dll',0x16d32),('comctl32.dll',0x37c54),('ddraw.dll',0x1b17c),('comdlg32.dll',0xba9d)]:
        old=next(r for r in read(ROOT/'performance-v45/multiply-catalog.json')['rows']if r['module']==module and r.get('window_rva')==at)
        known={a['new']for a in old['alternatives']}
        result=engine.search(bytes.fromhex(old['old']),seconds=6,max_candidates=256,max_extra_bytes=4)
        candidates={a['new']for a in result['alternatives']}|known
        # Fuse the modulo-2^32 multiply and its doubling LEA in COMCTL32.
        # The separate endpoint proof must still preserve all six flags.
        if module=='comctl32.dll':
            for asm in ['lea eax,[ecx+2];sub eax,esi;add eax,eax','mov eax,ecx;sub eax,esi;lea eax,[eax+eax+4]']:
                candidates.add(engine.s.d.asm(asm,0).hex())
        proved=[];rejected=[]
        for c in sorted(candidates,key=lambda c:(len(c),c))[:16]:
            p=engine.prove(bytes.fromhex(old['old']),bytes.fromhex(c),live_flags=['CF','PF','AF','ZF','SF','OF'])
            (proved if p.get('proved')else rejected).append(dict(new=c,known_v45=c in known,bytes_saved=(len(old['old'])-len(c))//2,proof=p))
        rows.append(dict(module=module,window_rva=at,image_sha256=old['image_sha256'],old=old['old'],search=result,proved=proved,rejected=rejected,
            all_six_flags_required=True,interior_entry_exception_debug_and_lifetime_contract_closed=False,installed=False))
        print('v48 target search',module,hex(at),len(proved),'endpoint proofs',flush=True)
    emit('profile-priority-multiply-search.json',dict(rows=rows,method_source_sha256=sha(__file__),engine_sha256=sha(engine.__file__),
        grammar=['addition and subtraction chains','LEA and shifts','reuse source and intermediate affine expressions','modular suffix fusion'],
        exhaustive=False,prior_discoveries_not_new=True,whole_code_certificates=0,bytes_certified_assigned_reused=0))
if __name__=='__main__':main()
