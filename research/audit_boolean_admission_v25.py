"""Boundary-preserving realization; no assumption that final-state proof is enough."""
from boolean_v24 import *
from static_386_plan import metadata_ranges
import bisect,hashlib
DEST=ROOT/'boolean-v25'

def main():
    DEST.mkdir(exist_ok=True);oldrows=json.loads((ROOT/'boolean-v24/partial-mask-exact-candidates.json').read_text())['candidates'];reports=[];approved=[]
    for key in sorted({r['module'] for r in oldrows}):
        source=(OUT/'source'/key).read_bytes();p,d,protected,reach=decode_lite(source);rs=[r for r in oldrows if r['module']==key];starts=sorted(r['rva'] for r in rs);byat={r['rva']:r for r in rs};refs=collections.defaultdict(list);indirect=[];pred=collections.defaultdict(set);roots={p.OPTIONAL_HEADER.AddressOfEntryPoint};exports={s.address:s.name.decode() if s.name else str(s.ordinal) for s in p.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder};roots.update(exports)
        def register(kind,at,target,detail=''):
            n=bisect.bisect_right(starts,target)-1
            if n>=0 and starts[n]<target<byat[starts[n]]['end_rva']:refs[starts[n]].append(dict(kind=kind,from_rva=at,to_rva=target,detail=detail))
        for pc in d.ins:
            i=d[pc]
            if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL):
                if i.operands and i.operands[0].type==X86_OP_IMM:
                    target=i.operands[0].imm&0xffffffff;register('direct transfer',pc,target,text(i))
                    if i.group(CS_GRP_CALL) and pc in reach:roots.add(target)
                elif i.group(CS_GRP_JUMP):indirect.append(dict(rva=pc,asm=text(i)))
            for target in nexts(i):
                if not i.group(CS_GRP_CALL) or target==pc+i.size:pred[target].add(pc)
        fixes=[]
        for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
            for f in block.entries:
                if f.type!=3:continue
                fixes.append(f.rva);value=int.from_bytes(p.get_data(f.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase;register('HIGHLOW pointer',f.rva,value)
        for at in range(len(source)-3):
            value=int.from_bytes(source[at:at+4],'little')
            for target,kind in [(value,'raw RVA'),(value-p.OPTIONAL_HEADER.ImageBase,'raw VA')]:
                n=bisect.bisect_right(starts,target)-1
                if n>=0 and starts[n]<target<byat[starts[n]]['end_rva']:
                    try:rva=p.get_rva_from_offset(at)
                    except Exception:continue
                    register(kind,rva,target)
        roots=sorted(r for r in roots if r in d);ranges=metadata_ranges(p);results=[]
        strong=set();todo=[p.OPTIONAL_HEADER.AddressOfEntryPoint]+list(exports)
        while todo:
            pc=todo.pop()
            if pc in strong or pc not in d:continue
            strong.add(pc);todo.extend(nexts(d[pc]))
        def raw_coincidence(ref):
            at=ref['from_rva'];end=at+4;first=next((x for x in range(at-14,at+1) if x in strong and x<=at<x+d[x].size),None)
            if first is None or any(at<f+4 and end>f for f in fixes):return None
            pc=first;instructions=[]
            while pc<end:
                if pc not in strong:return None
                i=d[pc];instructions.append(i);pc+=i.size
            # Exact address-valued immediate/displacement fields remain real
            # references. Relative control displacement fields are not RVA/VA
            # fields; their actual target has an independent direct census.
            for i in instructions:
                for offset,size in [(i.imm_offset,i.imm_size),(i.disp_offset,i.disp_size)]:
                    if size==4 and i.address+offset==at:
                        if not (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL)):return None
            return dict(reference=ref,reason='Substring of rooted instructions, not an absolute address field; relative transfers checked independently',instructions=[dict(rva=i.address,bytes=i.bytes.hex(),asm=text(i)) for i in instructions])
        def jump_table(pc):
            i=d[pc]
            if len(i.operands)!=1 or i.operands[0].type!=xc.X86_OP_MEM:return None
            mem=i.operands[0].mem
            if mem.base or not mem.index or mem.scale!=4 or mem.segment:return None
            parents=pred[pc]
            if len(parents)!=1 or pc in roots:return None
            branch=d[next(iter(parents))]
            if branch.mnemonic!='ja' or branch.address+branch.size!=pc or len(pred[branch.address])!=1:return None
            cmp=d[next(iter(pred[branch.address]))]
            if cmp.mnemonic!='cmp' or len(cmp.operands)!=2 or cmp.operands[0].type!=X86_OP_REG or cmp.operands[0].reg!=mem.index or cmp.operands[0].size!=4 or cmp.operands[1].type!=X86_OP_IMM:return None
            bound=cmp.operands[1].imm
            if not 0<=bound<=255:return None
            table=((mem.disp&0xffffffff)-p.OPTIONAL_HEADER.ImageBase)&0xffffffff;sec=p.get_section_by_rva(table)
            if not sec or sec.Characteristics&0x80000000:return None
            fields=[table+4*n for n in range(bound+1)]
            if not all(f in fixes for f in fields):return None
            targets=[int.from_bytes(p.get_data(f,4),'little')-p.OPTIONAL_HEADER.ImageBase for f in fields]
            if not all(t in d for t in targets):return None
            return dict(rva=pc,index=i.reg_name(mem.index),bound=bound,table_rva=table,read_only_section=sec.Name.rstrip(bytes(1)).decode(),all_entries_HIGHLOW=True,targets=targets,bounds_check=dict(cmp_rva=cmp.address,ja_rva=branch.address,default_rva=branch.operands[0].imm),proof='Only incoming direct predecessor is fallthrough of JA after CMP same uint32 index,bound; table entries are immutable relocated pointers')
        for r in rs:
            a=r['rva'];old=bytes.fromhex(r['original']);ins=decode(old);assert len(old)==8 and [i.size for i in ins]==[2,3,3] and old[2:4]==b'\x66\x8b'
            new=old[:2]+b'\x0f\xb7'+old[4:];assert [i.size for i in decode(new)]==[2,3,3]
            prefix=[]
            for end in [2,5,8]:
                proof=prove(old[:end],new[:end]);assert proof and set(proof['flags_requiring_kill'])<= {'AF'}
                ar,af,au=model(old[:end]);br,bf,bu=model(new[:end]);assert au==bu and all(unsat(af[f]!=bf[f]) for f in FLAGS if f not in au|bu)
                prefix.append(dict(boundary=end,all_GPR_bits_UNSAT=True,all_defined_flags_UNSAT=True,old_undefined=sorted(au),new_undefined=sorted(bu),unchanged_XOR_and_AND_same_boundaries=True))
            root=roots[max(0,bisect.bisect_right(roots,a)-1)];limit=next((x for x in roots if x>a),p.OPTIONAL_HEADER.SizeOfImage);seen=set();todo=[root];computed=[];tables=[]
            while todo:
                pc=todo.pop()
                if pc in seen or pc not in d or not root<=pc<limit:continue
                seen.add(pc);i=d[pc]
                if i.group(CS_GRP_JUMP) and (not i.operands or i.operands[0].type!=X86_OP_IMM):
                    tab=jump_table(pc)
                    if tab:
                        tables.append(tab);todo.extend(tab['targets'])
                    else:computed.append(dict(rva=pc,asm=text(i)))
                else:todo.extend([pc+i.size] if i.group(CS_GRP_CALL) else nexts(i))
            reasons=[]
            if a not in seen:reasons.append('function ownership/CFG not established')
            if computed:reasons.append('unresolved indirect jump in containing function')
            realrefs=[];excluded=[]
            for ref in refs[a]:
                if ref['kind'].startswith('raw '):
                    why=raw_coincidence(ref)
                    if why:excluded.append(why);continue
                realrefs.append(ref)
            if realrefs:reasons.append('pointer or transfer into candidate interior')
            if pred[a+2]!={a} or pred[a+5]!={a+2}:reasons.append('alternate predecessor of dependent partial copy')
            if any(a<end and a+8>begin for begin,end,_ in ranges):reasons.append('PE metadata overlap')
            if any(a<x+4 and a+8>x for x in fixes):reasons.append('relocation overlap')
            if a//4096!=(a+7)//4096:reasons.append('instruction fetch crosses page')
            # All three instructions are nonprivileged, pure GPR operations,
            # no LOCK, memory, segment loads, implicit stack or new fault class.
            for i in decode(new):assert all(o.type in [X86_OP_REG,X86_OP_IMM] for o in i.operands)
            row=dict(module=key,rva=a,end_rva=a+8,bytes=8,original=old.hex(),replacement=new.hex(),kind='BOOLEAN_BOUNDARY_PRESERVING',original_asm=[text(i) for i in ins],new_asm=[text(i) for i in decode(new)],prefix_proofs=prefix,original_aggressive_rewrite=r['replacement'],aggressive_rejected_reason='Changes instruction boundaries and #DB single-step/execute-breakpoint contexts',containing_root_rva=root,containing_export=exports.get(root),containing_CFG_instructions=len(seen),indirect_jumps_in_function=computed,resolved_jump_tables=tables,interior_references=realrefs,proved_raw_literal_coincidences=excluded,status='static_approved' if not reasons else 'rejected',reasons=reasons,source_sha256=core.sha(source),old_core_cycles_386=6,new_core_cycles_386=7,prefix_cost_must_be_measured=True,scope='Ordinary supported control entries and unedited architectural exception resumes. Arbitrary debugger/NtContinue edits that violate the zeroing predecessor invariant are not a supported internal entry contract. No claim of resolving arbitrary computed jumps across the entire original module.')
            results.append(row)
            if not reasons:approved.append(row)
        reports.append(dict(module=key,sha256=core.sha(source),all_module_indirect_jumps=indirect,candidates=results))
        print(key,collections.Counter(r['status'] for r in results),flush=True)
    result=dict(modules=reports,candidates=approved,approved=len(approved),rejected=len(oldrows)-len(approved),original_aggressive_rewrites_applied=0,applied=False,policy='Retain XOR and AND, replace only 66 8B with 0F B7. Three instruction lengths and every architectural boundary unchanged. Conditional 386-only initialization required.')
    (DEST/'admission.json').write_text(json.dumps(result,indent=2)+'\n');print('Static admitted',len(approved),flush=True)

if __name__=='__main__':main()
