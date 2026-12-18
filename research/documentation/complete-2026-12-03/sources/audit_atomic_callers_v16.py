"""Conservative local review of imported Exchange/Increment caller sites."""
import json,collections,csv
from audit_atomic_folds import OUT,ROOT,flags_dead,proof
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_MEM,X86_OP_IMM
from inspect_installed_boot import FAT16
import pefile,hashlib

def main():
    source=json.loads((OUT/'import-call-sites.json').read_text());md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    rows=[];fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');import_maps={}
    for x in source['sites']:
        if x['api'] not in ['InterlockedExchange','InterlockedIncrement']:continue
        d={}
        for item in x['context']:
            at=int(item['rva'],16);i=next(md.disasm(bytes.fromhex(item['bytes']),at));d[at]=i
        call=int(x['call_rva'],16);i=d[call];end=call+i.size
        if x['guest_path'] not in import_maps:
            data=fs.content(x['guest_path']);assert hashlib.sha256(data).hexdigest()==x['source_sha256']
            p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([1])
            import_maps[x['guest_path']]=(p,{s.address:(dep.dll.decode().lower(),s.name.decode() if s.name else None) for dep in p.DIRECTORY_ENTRY_IMPORT for s in dep.imports})
        p,slots=import_maps[x['guest_path']];operand=i.operands[0]
        if operand.type==X86_OP_MEM:slot=operand.mem.disp&0xffffffff
        else:
            assert operand.type==X86_OP_IMM
            thunk=next(md.disasm(p.get_data(operand.imm&0xffffffff,6),operand.imm&0xffffffff))
            assert thunk.mnemonic=='jmp' and thunk.operands[0].type==X86_OP_MEM
            slot=thunk.operands[0].mem.disp&0xffffffff
        dll,api=slots[slot];assert api==x['api'] and dll=='kernel32.dll'
        eax=proof(d,end,'eax');cf=flags_dead(d,end,['CF'])
        row={k:x[k] for k in ['module','guest_path','source_sha256','call_rva','api']}
        row.update(call_bytes=i.bytes.hex(),call_size=i.size,eax_dead_in_local_context=eax['safe'],
                   imported_dll_verified=dll,
                   cf_dead_in_local_context=cf['safe'],eax_liveness_proof=eax,cf_liveness_proof=cf,
                   installed_callsite_patch=False)
        if x['api']=='InterlockedExchange':
            row.update(strategy='central_Kernel32_v16_XCHG',
                inline_386_prototype='pop ecx; pop edx; mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax',
                inline_candidate_requires_cave_and_cpu_selector=True,
                reason='Central export already supplies 386 XCHG to this imported caller. The exact 8-byte POP/MOV/XCHG/CMP sequence reproduces the two-argument stdcall result and actual volatile-register/flag effects; a 6-byte IAT CALL cannot hold it plus a CPU selector. No per-caller speedup measured.')
        else:
            safe=eax['safe'] and cf['safe']
            row.update(strategy='local_LOCK_INC_candidate' if safe else 'not_proven_dead_result_and_cf_locally',
                reason='LOCK INC needs no old-value return, but the original InterlockedIncrement returns the new value in EAX. CF also differs from the final XADD/INC implementation. Both must be proved dead, or additional result/flag logic retained. A separate 386/486 selector, PE/control-flow review and paging tests are still required.')
        rows.append(row)
    fs.close()
    exchange=[x for x in rows if x['api']=='InterlockedExchange'];inc=[x for x in rows if x['api']=='InterlockedIncrement']
    modules=[]
    for path in sorted({x['guest_path'] for x in rows}):
        subset=[x for x in rows if x['guest_path']==path]
        modules.append({'guest_path':path,'exchange_calls':sum(x['api']=='InterlockedExchange' for x in subset),
                        'increment_calls':sum(x['api']=='InterlockedIncrement' for x in subset),
                        'increment_local_candidates':sum(x['strategy']=='local_LOCK_INC_candidate' for x in subset)})
    result={'exchange_calls':len(exchange),'exchange_module_paths':len({x['guest_path'] for x in exchange}),
            'increment_calls':len(inc),'increment_module_paths':len({x['guest_path'] for x in inc}),
            'increment_local_dead_result_and_cf_candidates':sum(x['strategy']=='local_LOCK_INC_candidate' for x in inc),
            'increment_modules_with_local_candidates':len({x['guest_path'] for x in inc if x['strategy']=='local_LOCK_INC_candidate'}),
            'previous_native_xadd_lock_inc_alternatives':105,'previous_native_sites_already_direct_lock_add_in_v15':142,
            'all_1198_call_imports_verified_kernel32':True,
            'modules':modules,'sites':rows,'installed_callsite_patches':0,
            'limits':'Uses saved v13 decoded local contexts, not full CFGs: conservative false negatives are expected. Candidate code/data, all interior entries and full paging are not approved by this report; named imports are verified separately. Dynamic GetProcAddress/indirect alias calls are outside the scan.'}
    (ROOT/'reports/kernel-386-v16-atomic-callers.json').write_text(json.dumps(result,indent=2)+'\n')
    with (ROOT/'reports/kernel-386-v16-atomic-callers.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['module','guest_path','call_rva','api','call_size','eax_dead_in_local_context','cf_dead_in_local_context','strategy'];w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    print({k:v for k,v in result.items() if k not in ['sites','modules']})
    print('Increment candidate modules',[(m['guest_path'],m['increment_local_candidates']) for m in modules if m['increment_local_candidates']])

if __name__=='__main__':main()
