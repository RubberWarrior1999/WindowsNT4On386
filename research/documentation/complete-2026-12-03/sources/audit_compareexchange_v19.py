"""Revalidate the 13 imported CAS sites; do not weaken conditional semantics."""
from pathlib import Path
import json,hashlib
from audit_increment_v17 import Flow,proof,pefile,FAT16
ROOT=Path(__file__).resolve().parent
CLASSES={
 ('mqlogmgr.dll',0xfd6e):'install_pointer_only_if_null',
 ('ws2help.dll',0x1f77):'increment_only_while_nonnegative',('ws2help.dll',0x1fec):'increment_only_while_nonnegative',
 ('ws2help.dll',0x2015):'install_bucket_entry_only_if_null',('ws2help.dll',0x2041):'replace_only_expected_entry',
 ('ws2help.dll',0x2280):'remove_only_expected_entry',('rpcss.exe',0x129b9):'install_heap_only_if_null',
 ('rpcss.exe',0x13087):'install_handle_only_if_null',('rpcrt4.dll',0x2fad9):'publish_node_with_dependent_next_pointer',
 ('rpcrt4.dll',0x40fc5):'install_heap_only_if_null',('rpcrt4.dll',0x416c5):'install_handle_only_if_null',
 ('rpcltscm.dll',0x2b45):'initialize_count_only_if_minus_one',('gdi32.dll',0x2ec8):'acquire_owner_only_if_unowned'}
def main():
    inv=json.loads((ROOT/'reports/atomic-folds-study/import-call-sites.json').read_text());calls=[x for x in inv['sites'] if x['api']=='InterlockedCompareExchange'];assert len(calls)==13
    fs=FAT16(ROOT/'vm/original-386/disk-386-v18.img');rows=[]
    for guest in sorted({x['guest_path'] for x in calls}):
        data=fs.content(guest);p=pefile.PE(data=data);f=Flow(p)
        slots={s.address:(d.dll.lower(),s.name) for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        for old in [x for x in calls if x['guest_path']==guest]:
            a=int(old['call_rva'],16);name=old['module'];raw=p.get_data(a,6)
            assert raw.hex()==next(x['bytes'] for x in old['context'] if int(x['rva'],16)==a)
            i=next(f.md.disasm(raw,a));slot=i.operands[0].mem.disp&0xffffffff
            assert raw[:2]==b'\xff\x15' and slots[slot]==(b'kernel32.dll',b'InterlockedCompareExchange')
            kind=CLASSES[(name,a)];eax=proof(f.cone(a+6),a+6,'eax')
            if kind=='increment_only_while_nonnegative':
                why='An external writer can install a negative sentinel after the read. CAS retries and rechecks the guard; unconditional LOCK INC would modify the sentinel.'
            elif kind=='publish_node_with_dependent_next_pointer':
                why='node.next depends on the observed head. CAS must retry that store with a fresh head; a single XCHG can lose a concurrently published node or expose an incompletely linked node.'
            else:
                why='The full DWORD write is conditional on an expected pointer/owner/sentinel. An unconditional 386 RMW can overwrite a different current value. Discarding old EAX does not remove this predicate.'
            rows.append({'module':name,'guest_path':guest,'source_sha256':hashlib.sha256(data).hexdigest(),
                'rva':a,'rva_hex':hex(a),'original_bytes':raw.hex(),'classification':kind,
                'rooted_code':a in f.direct or a in f.address_taken,'eax_dead_after_call':eax['safe'],
                'context':[(at,*f.lite[at]) for at in sorted(f.lite) if a-32<=at<=a+24],
                'approved_direct_replacement':False,'original_call_preserved':True,'reason':why})
    k=fs.content('/WINNT/SYSTEM32/KERNEL32.DLL');kp=pefile.PE(data=k);e=next(x for x in kp.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'InterlockedCompareExchange')
    assert e.address==0x514c and kp.get_data(e.address,19).hex()=='8b4c24048b5424088b44240c900fb111c20c00'
    fs.close()
    result={'version':'v19','reviewed_import_calls':13,'approved_new_direct_replacements':0,'sites':rows,
        'native_export_rva':hex(e.address),'native_export_bytes':kp.get_data(e.address,19).hex(),
        'kernel32_sha256':hashlib.sha256(k).hexdigest(),
        'policy':'Retain the existing user-mode 386 exception compatibility path and native 486+ CMPXCHG. No CLI/STI in Ring 3 or generic non-atomic CMP/MOV substitution.',
        'limits':'Direct IAT/import-thunk inventory only; dynamic resolution and all arbitrary writers are not exhaustively followed. No single-RMW equivalence is approved for these actual conditional protocols.'}
    (ROOT/'reports/kernel-386-v19-compareexchange-review.json').write_text(json.dumps(result,indent=2)+'\n')
    print('13 current CAS callers reviewed; 0 safe new direct RMW folds; all original calls retained')
if __name__=='__main__':main()
