"""Boolean candidate audit; shorter code is not installed without block packing.

Same-page pure register windows, known control entry/relocation fences, bitvector
proof and fault-aware flag liveness. Unknown computed entries remain a release
blocker, rather than being silently declared absent.
"""
from boolean_v24 import *
import hashlib,time
DEST=ROOT/'boolean-v24'
LOGIC={'and','or','xor','not','test','cmp','bswap','bt','bts','btr','btc'}

def scan(key,data):
    p,d,protected,reach=decode_lite(data);rows=[];attempted=0
    fixes=[f.rva for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for f in block.entries if f.type==3]
    for a,(size,mn,operand) in sorted(d.ins.items()):
        if mn not in OPS or a not in reach:continue
        seq=[];pc=a;logic=0
        for n in range(5):
            if pc not in d or (pc!=a and pc in protected):break
            i=d[pc]
            if i.mnemonic not in OPS or any(o.type not in (X86_OP_REG,X86_OP_IMM) for o in i.operands):break
            if any(q not in (0,0x66) for q in i.prefix):break
            if any(o.type==X86_OP_REG and i.reg_name(o.reg) not in FAMILIES for o in i.operands):break
            seq.append(i);pc+=i.size;logic+=i.mnemonic in LOGIC
            if (a>>12)!=(pc-1)>>12:break
            if len(seq)<2 or logic<2:continue
            # Avoid solving unrelated register chains: some read/write family
            # must occur in at least two logical operations.
            touched=collections.Counter()
            for q in seq:
                if q.mnemonic in LOGIC:
                    touched.update({FAMILIES[q.reg_name(o.reg)][0] for o in q.operands if o.type==X86_OP_REG})
            if not touched or max(touched.values())<2:continue
            attempted+=1;raw=p.get_data(a,pc-a)
            for alt in proposals(seq):
                bits=alt['proof']['flags_requiring_kill']
                proof=flags_dead(d,pc,bits) if bits else dict(safe=True,flags=[],visited_rvas=[],reasons=[])
                reasons=[]
                if not proof['safe']:reasons.append('observable_flags_or_exception_context')
                if any(a<x+4 and pc>x for x in fixes):reasons.append('relocation_overlap')
                oldcycles=cycles386(seq);newcycles=cycles386(decode(bytes.fromhex(alt['new_bytes'])))
                if oldcycles is not None and newcycles>=oldcycles:reasons.append('no_core_cycle_saving')
                rows.append(dict(module=key,rva=a,end_rva=pc,original=raw.hex(),old_asm=[text(q) for q in seq],**alt,flags_proof=proof,old_core_cycles_386=oldcycles,new_core_cycles_386=newcycles,core_cycles_saved_386=oldcycles-newcycles if oldcycles is not None else None,status='value_and_flags_qualified' if not reasons else 'rejected',reasons=reasons,installed=False,release_obligations=['pack basic block without executed padding','prove computed/shared entries and exception consumers','preserve original >=486 route','measure independently on four CPUs']))
    return dict(module=key,sha256=hashlib.sha256(data).hexdigest(),attempted_windows=attempted,candidates=rows)

def main():
    DEST.mkdir(exist_ok=True)
    files=sorted((OUT/'source').glob('*'));results=[]
    if '--extended' in sys.argv:files=sorted((OUT/'exhaustive/pe-candidates').glob('*'))
    for path in files:
        if not path.is_file():continue
        report=scan(path.name,path.read_bytes());results.append(report)
        (DEST/(path.name+'.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(path.name,report['attempted_windows'],'windows',len(report['candidates']),'proposals',flush=True)
        summary=dict(modules=len(results),attempted_windows=sum(x['attempted_windows'] for x in results),qualified=sum(y['status']=='value_and_flags_qualified' for x in results for y in x['candidates']),rejected=sum(y['status']=='rejected' for x in results for y in x['candidates']),installed=0,complete=False,model='register-only, 8/16/32-bit, explicit undefined flags, fault-aware liveness; bounded windows <=5 instructions',solver=z.get_version_string())
        (DEST/('extended-summary.json' if '--extended' in sys.argv else 'summary.json')).write_text(json.dumps(summary,indent=2)+'\n')
    summary['complete']=True;(DEST/('extended-summary.json' if '--extended' in sys.argv else 'summary.json')).write_text(json.dumps(summary,indent=2)+'\n');print(summary,flush=True)

if __name__=='__main__':main()
