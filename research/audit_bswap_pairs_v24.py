"""Pair opportunities are separate from Boolean cancellation and cave reuse."""
from second_pass_v23 import *
DEST=ROOT/'reserved-space-v24'
SAFE={'mov','movzx','movsx','lea','and','or','xor','not','add','sub','adc','sbb','inc','dec','neg','shl','sal','shr','sar','rol','ror','shld','shrd','xchg','cmp','test'}

def main():
    output=[]
    for key,mpath in META.items():
        m=json.loads(mpath.read_text());bs=sorted((x for x in m['operations'] if x['operation']=='bswap'),key=lambda x:x['rva'])
        native=ROOT/'kernel-386-v14/source'/('win32k.sys' if 'win32k' in key else key)
        if key=='win32k.sys':native=ROOT/'reports/iso-v21/mp-modules/source/win32k.sys'
        p,d,protected,reach=decode_lite(native.read_bytes())
        fixes=[f.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in b.entries if f.type==3]
        for a,b in zip(bs,bs[1:]):
            reasons=[];start=a['rva'];end=b['rva']+2;gap=b['rva']-start-2
            if gap>64:reasons.append('more_than_64_intervening_bytes')
            ins=[];pc=start+2
            if gap<=64:
                while pc<b['rva'] and pc in d:
                    i=d[pc];ins.append(i);pc+=i.size
                    if i.mnemonic not in SAFE:reasons.append('control_privilege_or_post386_intervening_opcode')
                    if i.mnemonic!='lea' and any(o.type==3 for o in i.operands):reasons.append('intervening_memory_access_or_fault_PC')
                    if any(o.type==1 and i.reg_name(o.reg) in ['esp','sp'] for o in i.operands[:1]):reasons.append('intervening_stack_pointer_mutation')
                if pc!=b['rva']:reasons.append('incomplete_intervening_decode')
            if any(start<x<end for x in protected):reasons.append('shared_or_direct_control_entry')
            if any(start<x+4 and end>x for x in fixes):reasons.append('interior_relocation')
            aw=next(w for w in m['windows'] if start in w['items']);bw=next(w for w in m['windows'] if b['rva'] in w['items'])
            if aw['items']!=[start] or bw['items']!=[b['rva']]:reasons.append('multi_operation_window_requires_joint_rewrite')
            integrated=(key=='vga.dll' and (start,b['rva']) in PAIRS) or (key in ['up-win32k.sys','win32k.sys'] and (start,b['rva'])==(0x40e78,0x40e7a))
            output.append(dict(module=key,first_rva=start,second_rva=b['rva'],gap_bytes=gap,intervening=[dict(rva=i.address,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str) for i in ins],known_entry_and_relocation_fences_checked=True,status='existing_tested_pair_prototype' if integrated else 'register_only_candidate_requires_reference_and_layout_proof' if not reasons else 'rejected',reasons=sorted(set(reasons)),integrated_in_386_overlay_prototype=integrated,native_486_original_retained=True))
    report=dict(candidates=output,existing_pair_prototypes=sum(x['integrated_in_386_overlay_prototype'] for x in output),new_static_candidates=sum(x['status']=='register_only_candidate_requires_reference_and_layout_proof' for x in output),limits='Adjacent BSWAP operations from the retained five-module helper metadata, gap <=64 bytes. Memory and fault PCs are not moved. Unknown indirect references are not assumed absent. Boolean BSWAP-mask conjugation/cancellation is audited separately.')
    (DEST/'bswap-pairs.json').write_text(json.dumps(report,indent=2)+'\n');print({k:v for k,v in report.items() if k!='candidates'},flush=True)

if __name__=='__main__':main()
