"""Apply encoding-aware copy propagation to exact NT4 register windows.

Bounded candidate refinement, not a production or whole-function certificate.
"""
from build_alias_v46 import ROOT, OUT, REF, read, sha, put, emit
import multiply_factory_v45 as factory
from capstone.x86_const import X86_OP_REG
from collections import Counter

def main():
    factory.base.engine.OUT=OUT/'SMT-multiply'
    old_catalog=read(ROOT/'performance-v45/multiply-catalog.json')
    chosen=[]; seen=set()
    for name in ['gdi32.dll','user32.dll','win32k.sys','kernel32.dll','ntdll.dll','ntoskrnl.exe']:
        pool=[r for r in old_catalog['rows'] if r['module']==name and r.get('alternatives')
              and r.get('width')==32 and not r.get('interior_static_references') and not r.get('window_fixups')]
        for r in pool:
            if r['old'] in seen: continue
            ins=list(factory.md.disasm(bytes.fromhex(r['old']),r['window_rva']))
            mul=next(i for i in ins if i.address==r['rva'])
            dst=mul.reg_name(mul.operands[0].reg); src=mul.reg_name(mul.operands[1].reg)
            if ins[0].address<mul.address:
                pre=ins[0]
                if pre.mnemonic!='mov' or pre.reg_name(pre.operands[0].reg)!=src: continue
                src=pre.reg_name(pre.operands[1].reg)
            suffix=ins[ins.index(mul)+1:]
            # Prioritize contexts ending with CMP/TEST, which define all flags
            # compared by the endpoint model instead of inheriting IMUL's
            # undefined arithmetic flags.
            if not suffix or suffix[-1].mnemonic not in ['cmp','test']: continue
            seen.add(r['old']); chosen.append((r,dst,src,suffix))
            if sum(x[0]['module']==name for x in chosen)>=4: break
    results=[]; queries=0
    prior_v44={(r['old'],a['new']) for r in read(REF/'synthesis-catalog.json')['rows']
               for mode in r['two_modes'].values() for a in mode}
    for r,dst,src,suffix in chosen:
        old=bytes.fromhex(r['old']); tail=b''.join(i.bytes for i in suffix)
        candidates=set()
        for code in factory.variants(r['multiplier'],dst,src,32):
            candidates.add(code+tail)
            ins=list(factory.md.disasm(code,0))
            if not ins or ins[-1].mnemonic!='shl' or not 0<ins[-1].operands[1].imm<=3: continue
            n=ins[-1].operands[1].imm
            # Move the shift only across independent MOVs. In particular,
            # never move it across an instruction consuming/writing dst.
            for pos,q in enumerate(suffix):
                if q.mnemonic=='add' and q.reg_name(q.operands[0].reg)==dst and q.operands[1].type==X86_OP_REG:
                    other=q.reg_name(q.operands[1].reg)
                    if other not in ['esp',dst]:
                        lea=factory.base.engine.s.d.asm(f'lea {dst},[{other}+{dst}*{1<<n}]',0)
                        candidates.add(code[:-ins[-1].size]+b''.join(i.bytes for i in suffix[:pos])+lea+b''.join(i.bytes for i in suffix[pos+1:]))
                    break
                if q.mnemonic!='mov' or any(q.reg_name(o.reg)==dst for o in q.operands if o.type==X86_OP_REG): break
        previous={a['new'] for a in r['alternatives']}
        candidates=sorted((c for c in candidates if len(c)<=len(old) and c!=old and c.hex() not in previous),key=lambda c:(len(c),factory.rank(c),c))[:3]
        accepted=[]; rejected=Counter()
        for c in candidates:
            proof=factory.base.engine.prove(old,c);queries+=1
            if proof.get('proved'):
                accepted.append(dict(new=c.hex(),bytes_saved=len(old)-len(c),proof=proof,
                    previously_in_v44=(old.hex(),c.hex()) in prior_v44,previously_in_v45=False,
                    actual_window_cost_measured=False,production_eligible=False))
            else: rejected[str(proof.get('result',proof.get('reason','UNKNOWN')))]+=1
        results.append(dict(module=r['module'],image_sha256=r['image_sha256'],rva=r['rva'],window_rva=r['window_rva'],
            multiplier=r['multiplier'],old=r['old'],alternatives=accepted,rejections=dict(rejected),
            interior_direct_references_in_v45=r['interior_static_references'],fixups_in_v45=r['window_fixups'],
            external_observers_and_computed_entries_closed=False))
        print('Refined',r['module'],hex(r['window_rva']),len(candidates),'queries',len(accepted),'endpoint proofs',flush=True)
    emit('multiply-refinement.json',dict(rows=results,queries=queries,
        input_catalog_sha256=sha(ROOT/'performance-v45/multiply-catalog.json'),
        models={str(p):sha(p) for p in [ROOT/'multiply_factory_v45.py',ROOT/'synth_multiply_v45.py',ROOT/'refine_multiply_v46.py']},
        bounded_search=True,new_production_integrations=0,new_API_timing_measurements=False,
        certified_or_reused_space_bytes=0))

if __name__=='__main__': main()
