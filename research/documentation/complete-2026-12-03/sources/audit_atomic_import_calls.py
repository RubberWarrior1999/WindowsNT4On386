"""Read-only scan of user-mode callers, including DLLs with no CMPXCHG opcode."""
from pathlib import Path
import sys,json,struct,collections,bisect
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM
from inspect_installed_boot import FAT16
from audit_atomic_folds import decode,sha,OUT
NAMES={b'InterlockedCompareExchange',b'InterlockedExchange',b'InterlockedExchangeAdd',b'InterlockedIncrement',b'InterlockedDecrement'}
def main():
    fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');native={x['guest_path'] for x in json.loads((ROOT/'reports/kernel-386-v14-extra-kernel-audit.json').read_text())['images']}
    rows=[];modules=[];screened=0
    for path in fs.files:
        if path in native:continue
        data=fs.content(path)
        if not data.startswith(b'MZ'):continue
        try:p=pefile.PE(data=data,fast_load=True);p.parse_data_directories([1])
        except pefile.PEFormatError:continue
        screened+=1
        slots={imp.address:imp.name.decode() for dep in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) for imp in dep.imports if imp.name in NAMES}
        if not slots:continue
        q=pefile.PE(data=data);d,protected,excluded=decode(q);addrs=sorted(d);index={a:n for n,a in enumerate(addrs)}
        stubs={}
        for a,i in d.items():
            if i.mnemonic=='jmp' and i.operands[0].type==X86_OP_MEM and not i.operands[0].mem.base and not i.operands[0].mem.index:
                value=i.operands[0].mem.disp&0xffffffff
                if value in slots:stubs[a]=slots[value]
        count=0
        for a,i in d.items():
            if not i.group(CS_GRP_CALL):continue
            api=None;o=i.operands[0]
            if o.type==X86_OP_MEM and not o.mem.base and not o.mem.index:api=slots.get(o.mem.disp&0xffffffff)
            elif o.type==X86_OP_IMM:api=stubs.get(o.imm&0xffffffff)
            if not api:continue
            n=index[a];after=[d[x] for x in addrs[n+1:n+10]];backedges=[]
            for x in after:
                if x.mnemonic in ['jne','jnz','je','jz'] and x.operands[0].type==X86_OP_IMM:
                    target=x.operands[0].imm&0xffffffff
                    if a-256<=target<=a:backedges.append({'branch':hex(x.address),'target':hex(target),'condition':x.mnemonic})
                if x.group(CS_GRP_RET) or x.mnemonic=='jmp' or x.group(CS_GRP_CALL):break
            context=[{'rva':hex(x),'asm':d[x].mnemonic+' '+d[x].op_str,'bytes':d[x].bytes.hex()} for x in addrs[max(0,n-22):n+12]]
            rows.append({'module':path.rsplit('/',1)[1].lower(),'guest_path':path,'source_sha256':sha(data),
                         'call_rva':hex(a),'api':api,'backedges_after_call':backedges,'context':context,
                         'status':'caller_loop_requires_dataflow_review' if backedges else 'ordinary_atomic_api_call'})
            count+=1
        modules.append({'guest_path':path,'atomic_imports':list(slots.values()),'call_sites':count});print(path,count,'atomic calls',flush=True)
    fs.close();result={'user_pe_files_screened':screened,'call_sites':len(rows),'apis':dict(collections.Counter(r['api'] for r in rows)),
                       'compare_exchange_calls':sum(r['api']=='InterlockedCompareExchange' for r in rows),
                       'compare_exchange_backward_loop_candidates':sum(r['api']=='InterlockedCompareExchange' and bool(r['backedges_after_call']) for r in rows),
                       'sites':rows,'modules':modules,'installed':False,
                       'limits':'Static direct IAT calls and import-thunk calls only. Dynamic GetProcAddress and indirect aliases need additional analysis.'}
    (OUT/'import-call-sites.json').write_text(json.dumps(result,indent=2)+'\n')
    print({k:v for k,v in result.items() if k not in ['sites','modules']},flush=True)
if __name__=='__main__':main()
