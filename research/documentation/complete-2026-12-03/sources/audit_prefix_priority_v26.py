"""Deep bounded synthesis in priority modules. Proof is not release admission."""
from prefix_alternatives_v26 import *
DEST=ROOT/'prefix-v26'
SUPPORTED={'mov','movzx','movsx','lea','and','or','xor','not','test','cmp','add','sub','inc','dec','neg','shl','sal','shr','sar','rol','ror','xchg','nop'}

def scan(path):
    data=path.read_bytes();p,d,protected,reach=decode_lite(data);rows=[];counts=collections.Counter();ends={pc+v[0]:pc for pc,v in d.ins.items()};strong=set();todo=[p.OPTIONAL_HEADER.AddressOfEntryPoint]+[s.address for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',type('Empty',(),{'symbols':[]})()).symbols if not s.forwarder]
    while todo:
        pc=todo.pop()
        if pc in strong or pc not in d:continue
        strong.add(pc);todo.extend(nexts(d[pc]))
    for pc in sorted(d.ins):
        i=d[pc]
        if 0x66 not in i.prefix:continue
        counts['operand_prefixed_instructions']+=1
        if pc not in reach:counts['not_rooted']+=1;continue
        if i.mnemonic not in SUPPORTED:counts['opcode_not_in_proof_model']+=1;continue
        if any(o.type==X86_OP_REG and i.reg_name(o.reg) not in FAMILIES for o in i.operands):counts['non_GPR']+=1;continue
        counts['analyzed']+=1;raw=bytes(i.bytes);back=[];at=pc
        for _ in range(8):
            if at in protected or at not in ends:break
            previous=ends[at];q=d[previous]
            if q.mnemonic not in SUPPORTED:break
            try:execute(bytes(q.bytes))
            except (ValueError,z.Z3Exception):break
            back.insert(0,q);at=previous
        context=b''.join(bytes(q.bytes) for q in back)
        try:state=execute(context)['regs']
        except (ValueError,z.Z3Exception):context=b'';back=[];state=execute(b'')['regs']
        options=alternatives(raw,32,state)
        if not options:counts['no_exact_size_alternative']+=1;continue
        for option in options:
            new=bytes.fromhex(option['bytes']);proof=equivalent(context+raw,context+new)
            if proof['proved']:
                # Minimize dependencies: every suffix that still proves the
                # same result is a smaller entry/reference obligation.
                for n in range(len(back)+1):
                    tail=b''.join(bytes(q.bytes) for q in back[n:]);small=equivalent(tail+raw,tail+new)
                    if small['proved']:prefix=tail;first=back[n].address if n<len(back) else pc;proof=small
                    else:break
                status='proved_every_boundary';counts['proved']+=1
            else:prefix=context;first=pc-len(context);status='rejected';counts['rejected']+=1
            rows.append(dict(module=path.name,rva=pc,end_rva=pc+i.size,file_offset=p.get_offset_from_rva(pc),original=raw.hex(),replacement=new.hex(),original_asm=text(i),new_asm=option['asm'],rule=option['rule'],context_rva=first,context=prefix.hex(),context_asm=[text(q) for q in instructions(prefix)],proof=proof,status=status,direct_entry_export_CFG_rooted=pc in strong,source_sha256=core.sha(data),operand_prefixes_eliminated=1,bytes_recovered=0,installed=False,release_obligations=['code identity and all entry/reference fences','mode and relocation proof','actual encoded timing','precise memory/debug tests for memory forms','initialization-only CPU selection']))
    return dict(module=path.name,sha256=core.sha(data),counts=dict(counts),candidates=rows,installed=False)

def main():
    folder=DEST/'priority';folder.mkdir(parents=True,exist_ok=True);results=[]
    for path in sorted((OUT/'source').glob('*')):
        if not path.is_file():continue
        r=scan(path);(folder/(path.name+'.json')).write_text(json.dumps(r,indent=2)+'\n');results.append(r);print(path.name,r['counts'],flush=True)
    total=collections.Counter()
    for r in results:total.update(r['counts'])
    (folder/'summary.json').write_text(json.dumps(dict(modules=len(results),counts=dict(total),complete=True,installed=0,scope='Priority PE32 modules, at most eight supported preceding instructions; every instruction boundary and memory event compared. No dead-register/flag shortcut. References and actual timing are separate admission gates.'),indent=2)+'\n')

if __name__=='__main__':main()
