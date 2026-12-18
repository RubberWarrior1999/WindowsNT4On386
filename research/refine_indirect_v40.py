"""Resolve import slots as typed evidence, preserving unknown runtime targets."""
from selector_performance_v40 import *
import capstone as cs
def main():
    raw=(ROOT/'superopt-v38/loaded-payloads/user32.dll').read_bytes();p,d,protected,reach=decode_lite(raw);base=p.OPTIONAL_HEADER.ImageBase
    imports={s.address:dict(dll=lib.dll.decode(),symbol=s.name.decode() if s.name else '#'+str(s.ordinal),IAT_RVA=s.address-base) for lib in p.DIRECTORY_ENTRY_IMPORT for s in lib.imports}
    prior=json.loads((ROOT/'superopt-v39/reference-closure.json').read_text());sites=prior['recursive_scan']['coverage']['unresolved_indirect_sites'];rows=[]
    for at in sites:
        i=d[at] if at in d else None;row=dict(rva=at,status='unresolved',actual_loaded_IAT_attested=False)
        if i:
            row.update(bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str,prior_CFG_reachable=at in reach)
            if len(i.operands)==1 and i.operands[0].type==cs.x86.X86_OP_MEM:
                mem=i.operands[0].mem
                if not mem.base and not mem.index and mem.disp&0xffffffff in imports:row.update(status='typed-external-import-slot',import_slot=imports[mem.disp&0xffffffff],local_selector_destination=False,external_consumer_closure_inherited=False)
                elif mem.index:row['status']='computed-indexed-destination-unresolved'
            elif len(i.operands)==1 and i.operands[0].type==cs.x86.X86_OP_REG:row['status']='register-destination-unresolved'
        rows.append(row)
    counts=dict(collections.Counter(r['status'] for r in rows));atomic_json(OUT/'indirect-reference-refinement.json',dict(source_sha256=core.sha(raw),rows=rows,counts=counts,all_indirects_closed=False,computed_reads_closed=False,external_consumers_closed=False,live_IAT_attestation_required=True,certified_bytes=0))
    candidates=[]
    for at in sorted(reach):
        i=d[at]
        if i.mnemonic in ['cmpxchg','xadd','bswap','lock cmpxchg','lock xadd']:candidates.append(dict(rva=at,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str,kind='inline opcode',frequency=None))
        elif i.mnemonic in ['call','jmp'] and i.operands and i.operands[0].type==cs.x86.X86_OP_MEM:
            mem=i.operands[0].mem;slot=imports.get(mem.disp&0xffffffff) if not mem.base and not mem.index else None
            if slot and any(s in slot['symbol'].lower() for s in ['interlockedexchangeadd','interlockedcompareexchange','interlockedexchange','interlockedincrement','interlockeddecrement']):candidates.append(dict(rva=at,bytes=bytes(i.bytes).hex(),asm=i.mnemonic+' '+i.op_str,kind='external primitive import',primitive=slot,frequency=None,same_module_helper=False))
    atomic_json(OUT/'local-reuse-candidates.json',dict(source_sha256=core.sha(raw),candidates=candidates,priority=['XADD','CMPXCHG','BSWAP'],certified_destinations=[],unknown_direct_helper_ownership_still_open=True,approved_reintegrations=0,external_kernel_helpers_cannot_be_copied_into_Ring3=True))
    print('Indirect classifications',counts,'primitive leads',len(candidates),'certified bytes 0',flush=True)
if __name__=='__main__':
    import collections
    main()
