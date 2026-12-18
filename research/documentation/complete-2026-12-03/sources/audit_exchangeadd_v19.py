"""Current-image ExchangeAdd review, including proved callee input kills."""
from pathlib import Path
import json,hashlib
from audit_increment_v17 import Flow,proof,pefile,FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_MEM
ROOT=Path(__file__).resolve().parent;OUT=ROOT/'kernel-386-v19'
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    inv=json.loads((ROOT/'reports/atomic-folds-study/import-call-sites.json').read_text())
    calls=[x for x in inv['sites'] if x['api']=='InterlockedExchangeAdd'];assert len(calls)==8
    OUT.mkdir(exist_ok=True);(OUT/'user-source').mkdir(exist_ok=True)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v18.img');cached={};rows=[];summaries=[]
    def load(guest):
        if guest not in cached:
            data=fs.content(guest);p=pefile.PE(data=data);cached[guest]=(data,p,Flow(p))
        return cached[guest]
    def resolve(dll,name):
        for _ in range(8):
            guest='/WINNT/SYSTEM32/'+dll.upper();data,p,f=load(guest)
            e=next(x for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name==name.encode())
            if not e.forwarder:return guest,data,p,f,e.address
            dll,name=e.forwarder.decode().rsplit('.',1)
            if not dll.lower().endswith('.dll'):dll+='.dll'
        raise AssertionError('Forwarder cycle')
    for guest in sorted({x['guest_path'] for x in calls}):
        data,p,f=load(guest);name=guest.rsplit('/',1)[1].lower();(OUT/'user-source'/name).write_bytes(data)
        slots={s.address:(d.dll.decode().lower(),s.name.decode() if s.name else None) for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        for old in [x for x in calls if x['guest_path']==guest]:
            a=int(old['call_rva'],16);raw=p.get_data(a,6);i=next(f.md.disasm(raw,a));reasons=[]
            assert i.mnemonic=='call' and i.size==6 and raw[:2]==b'\xff\x15' and i.operands[0].type==X86_OP_MEM
            slot=i.operands[0].mem.disp&0xffffffff;assert slots[slot]==('kernel32.dll','InterlockedExchangeAdd')
            assert raw.hex()==next(x['bytes'] for x in old['context'] if int(x['rva'],16)==a)
            reach='entry_export_direct' if a in f.direct else 'address_taken_code_root' if a in f.address_taken else 'unproven'
            if reach=='unproven':reasons.append('unproven_code_reachability')
            edges=[(s,t) for s,t in f.edges if a<t<a+6];ptrs=[(s,t) for s,t in f.pointers.items() if a<t<a+6]
            if edges or ptrs or any(a<t<a+6 for t in f.exports):reasons.append('interior_entry')
            if f.metadata(a,6):reasons.append('metadata_overlap')
            fixes=sorted(x for x in f.fixes if a<=x<a+6)
            if fixes!=[a+2]:reasons.append('unexpected_relocations')
            decoded=dict(f.cone(a+6));eax=proof(decoded,a+6,'eax');used=[]
            # A known imported callee is a kill only when its *actual machine
            # code*, including forwarded exports, kills incoming EAX on every
            # path before a read. No blanket stdcall/volatile-register rule.
            for _ in range(4):
                if eax['safe'] or not eax['failure']:break
                pc,why=eax['failure'][0];ci=decoded.get(pc)
                if ci is None or ci.mnemonic!='call' or ci.operands[0].type!=X86_OP_MEM:break
                operand=ci.operands[0].mem
                if operand.base or operand.index or operand.disp not in slots:break
                dll,symbol=slots[operand.disp]
                if not symbol:break
                cg,cd,cp,cf,entry=resolve(dll,symbol);kill=proof(cf.cone(entry),entry,'eax')
                if not kill['safe']:break
                summary={'caller_rva':pc,'imported_dll':dll,'imported_name':symbol,'resolved_guest_path':cg,
                    'callee_sha256':sha(cd),'callee_entry_rva':entry,'incoming_EAX_killed_before_read':kill,
                    'rule':'Actual callee kills incoming EAX before any read on all paths, so the imported call is a proved full EAX definition.'}
                summaries.append(summary);used.append(summary)
                synthetic=next(f.md.disasm(bytes.fromhex('b800000000'),pc));decoded[pc]=synthetic
                eax=proof(decoded,a+6,'eax')
            if not eax['safe']:reasons.append('old_value_EAX_live_or_not_proven_dead')
            rows.append({'module':name,'guest_path':guest,'source_sha256':sha(data),'rva':a,'rva_hex':hex(a),
                'original_bytes':raw.hex(),'iat_rva':slot-p.OPTIONAL_HEADER.ImageBase,'replaced_relocations':fixes,
                'reachability':reach,'interior_edges':edges,'interior_pointers':ptrs,'eax_liveness_proof':eax,
                'callee_summaries':used,'cf_liveness_proof':{'safe':True,'rule':'No flag-death assumption: memory ADD and XADD produce identical defined flags.'},
                'accepted':not reasons,'reasons':reasons})
    fs.close();assert sum(x['accepted'] for x in rows)==4
    result={'version':'v19','reviewed_calls':8,'accepted_path_sites':4,'retained_original_calls':4,
        'sites':rows,'callee_summaries':summaries,'installed':False,
        'limits':'Exact current v18 hashes and known exports are required. Computed/modified imports and generated code are outside the proof. Callee summaries concern incoming EAX independence, not exception-PC identity.'}
    (ROOT/'reports/kernel-386-v19-exchangeadd-review.json').write_text(json.dumps(result,indent=2)+'\n')
    for x in rows:print(x['module'],x['rva_hex'],x['accepted'],x['reasons'],len(x['callee_summaries']),'callee summaries')
if __name__=='__main__':main()
