"""Validate every constant multiply in the full-CD inventory, without patching."""
from imul_synthesis_v23 import *
from arithmetic_lite_v23 import decode_lite
import static_386_liveness as live
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM


def main():
    input_name=sys.argv[1] if len(sys.argv)>1 else 'inventory.json';output_name=sys.argv[2] if len(sys.argv)>2 else 'proofs.json'
    inventory=json.loads((EX/input_name).read_text());rows=[];count=0
    for module in inventory['modules']:
        if not module.get('candidate_file'):continue
        data=(EX/'pe-candidates'/module['candidate_file']).read_bytes();p,d,protected,reach=decode_lite(data)
        reloc=[(r.rva,r.rva+4) for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for r in b.entries if r.type==3]
        for source in module['multiplications']:
            if source['constant'] is None:continue
            row=dict(source,module=module['name'],path=module['path'],sha256=module['sha256'],aliases=module['aliases']);at=row['rva'];size=len(bytes.fromhex(row['bytes']));end=at+size
            reasons=[];choices=row.get('exact_size_options',[])
            if row['double_width']:reasons.append('double_width_product_not_proved')
            if row['memory_operand']:reasons.append('memory_load_and_fault_semantics_not_proved')
            if at not in reach:reasons.append('not_rooted_code')
            if row['destination'] in ['esp','sp'] or row['variable_register'] in ['esp','sp']:reasons.append('stack_register_restriction')
            if any(a<end and b>at for a,b in reloc):reasons.append('relocation_overlap')
            if not choices:reasons.append('no_profitable_exact_size_sequence')
            flagproof=flags_dead(d,end,FLAGS,['CF','OF']);row['flags_proof']=flagproof
            if not flagproof['safe']:reasons.append('observable_or_unproved_flags')
            if any(at<x<end for x in protected):reasons.append('interior_control_entry')
            if row['constant_origin'] and row['constant_origin']['kind']=='loaded_register':
                start=row['constant_origin']['definition_rva']
                # The definition remains unchanged; no branch/relocation entry
                # may bypass it on the path to this constant-use instruction.
                if any(start<x<=at for x in protected):reasons.append('constant_definition_bypass')
            if choices:row['selected']=min(choices,key=lambda x:(x['instructions']!=1,x['cycles'],x['size']))
            # Scratch variants are generated for research only unless all-path
            # dead-output proof exists; never silently clobber another register.
            if row.get('selected',{}).get('scratch'):reasons.append('scratch_register_not_proved_dead')
            row['status']='approved_static' if not reasons else 'rejected';row['reasons']=reasons
            if row.get('fused_add'):
                f=row['fused_add'];proof=flags_dead(d,f['end_rva'],FLAGS);reject=[]
                if f['size']!=f['original_size']:reject.append('different_length')
                if any(at<x<f['end_rva'] for x in protected):reject.append('interior_control_entry')
                if any(a<f['end_rva'] and b>at for a,b in reloc):reject.append('relocation_overlap')
                if not proof['safe']:reject.append('flags_not_proved_dead')
                if at not in reach:reject.append('not_rooted_code')
                f.update(status='approved_static' if not reject else 'rejected',reasons=reject,flags_proof=proof)
            rows.append(row)
        count+=1
        if count%25==0:print('Proved',count,'constant-bearing modules;',sum(x['status']=='approved_static' for x in rows),'size-neutral candidates',flush=True)
    result=dict(source=inventory['source_iso'],source_sha256=inventory['sha256'],modules_proved=count,candidates=rows,
                all_constant_sites_classified=True,approved=sum(x['status']=='approved_static' for x in rows),
                limits='Static approval requires differential final-code tests and a module initialization/lifetime integration review before distribution. Full-CD inventory may contain remaining embedded-data false positives. No double-width or memory-source multiplication is approved. No claim of globally optimal sequences beyond bounded search.')
    (EX/output_name).write_text(json.dumps(result,indent=2)+'\n');print('Proofs complete',count,result['approved'],flush=True)


if __name__=='__main__':main()
