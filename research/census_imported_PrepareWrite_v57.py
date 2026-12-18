"""Current import consumer prefixes; distinguish loaded IAT binding from execution."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from audit_runtime_interlocked_v55 import Resident

def main():
    inventory=read(OUT/'context-zero20/import-consumers/inventory.json');md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;captures=[];output=[]
    for label in ['paint-diagnostic386-r2','paint-startup386-r1']:
        folder=OUT/label/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256'];cap=Resident.__new__(Resident);cap.data=ram.read_bytes();captures.append((label,meta,cap,sha(ram)))
    for consumer in inventory['importers']:
        name=consumer['name'];p=pe((ROOT/consumer['image']).read_bytes());record=read(ROOT/'kernel-386-v14'/(name+'.static.json'));data=p.get_memory_mapped_image();iat=consumer['imports'][0]['IAT_RVA'];rows=[];unclassified=[]
        for operation in record['operations']:
            lo=operation['stub_rva'];hi=lo+operation['stub_size'];block=data[lo:hi];signature=block.find(bytes.fromhex('9cfa6089e5'))
            if signature<0:continue
            start=lo+signature;ops=list(md.disasm(data[start:hi],start));calls=[(k,op)for k,op in enumerate(ops)if op.mnemonic=='call'and op.operands[0].type==3 and md.reg_name(op.operands[0].mem.base)=='ebx'and op.operands[0].mem.disp==iat]
            if not calls:continue
            assert len(calls)==1;k,call=calls[0];prefix=ops[:k+1];sp=0;stack=[];reason=None
            assert [op.mnemonic for op in prefix[:4]]==['pushfd','cli','pushal','mov']and prefix[3].op_str=='ebp, esp'
            for op in prefix[4:-1]:
                if op.mnemonic=='call':
                    if op.operands[0].type!=2 or op.operands[0].imm!=op.address+op.size:reason='Unexpected nonlocal internal call';break
                    sp-=4;stack.append(('PC',op.address+op.size))
                elif op.mnemonic=='push':sp-=4;stack.append(('arg',op.op_str))
                elif op.mnemonic=='pop':
                    if not stack or stack[-1][0]!='PC':reason='Unexpected argument pop';break
                    sp+=4;stack.pop()
                elif {'esp','ebp'}&{md.reg_name(r)for r in op.regs_access()[1]}:reason='Unexpected frame write';break
            ok=reason is None and sp==-16 and len(stack)==4 and stack[-2]==('arg','ebp');raw=data[start:call.address+call.size]
            row=dict(original_instruction_RVA=operation['rva'],operation=operation['operation'],prefix_RVA=start,call_RVA=call.address,prefix_bytes=raw.hex(),helper_IAT_RVA=iat,context_equals_helperSP_plus20=ok,
                kind='available codegen memory operation, dynamic invocation not inferred')
            if not ok:row['reason']=reason or str(stack);unclassified.append(row)
            resident=[]
            for label,meta,cap,digest in captures:
                module=next((x for x in meta['loaded_kernel_modules']if x['module'].lower()==name),None)
                if module is None:resident.append(dict(cohort=label,loaded=False));continue
                candidates=[0x30000]+list(dict.fromkeys(x['CR3']for x in meta['all_process_modules']if x['process'].lower()=='winlogon.exe'))
                evidence=None;errors=[]
                for cr3 in candidates:
                    try:
                        b=cap.read(module['base']+start,len(raw),cr3);pointer=struct.unpack('<I',cap.read(module['base']+iat,4,cr3))[0]
                        evidence=dict(cohort=label,loaded=True,CR3=cr3,base=module['base'],prefix_same=b==raw,IAT_target=pointer,IAT_target_is_original_PrepareWrite=pointer==0x801f2c40,RAM_sha256=digest);break
                    except(ValueError,struct.error)as ex:errors.append(str(ex))
                resident.append(evidence or dict(cohort=label,loaded=True,unavailable=errors))
            row['resident']=resident;rows.append(row)
        output.append(dict(module=name,canonical_sha256=consumer['canonical_sha256'],IAT_RVA=iat,prefixes=rows,unclassified=unclassified,
            static_codegen_metadata_sha256=sha(ROOT/'kernel-386-v14'/(name+'.static.json')),indirect_calls_not_necessarily_exhausted_by_codegen_inventory=True))
        print('Imported PrepareWrite',name,len(rows),'owned-frame call prefixes;',len(unclassified),'unclassified;loaded',any(x['loaded']for r in rows for x in r['resident']),flush=True)
    emit('context-zero20/import-consumers/caller-bindings.json',dict(time_UTC=utcnow(),modules=output,
        inventory_sha256=sha(OUT/'context-zero20/import-consumers/inventory.json'),
        installed_canonical_images_not_historical_whole_image_identity_used=True,
        present_or_loaded_not_proof_of_dynamic_invocation=True,public_external_caller_contract_not_universally_closed=True,
        no_new_VM_or_pagein_or_CPU_PIT_campaign=True,no_patch_or_admission=True))

if __name__=='__main__':main()
