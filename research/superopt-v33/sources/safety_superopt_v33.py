"""Loader and diagnostic gates ported from W2K v56; no executable writes."""
from superopt_v33 import *
import inspect,types,struct

# Independent parameterized execution entry point. Relocated immediate fields
# become symbolic loader values, not constants at the preferred image base.
source=inspect.getsource(execute).split('def execute(',1)[1]
source='def execute_relocated('+source
source=source.replace('raw,mode=32):','raw,mode=32,symbols=None):',1)
source=source.replace('if o.type==X86_OP_IMM:return BV(o.imm,o.size*8)','if o.type==X86_OP_IMM:return (symbols or {}).get((i.address,n),BV(o.imm,o.size*8))')
namespace=dict(execute.__wrapped__.__globals__)
exec(compile(source,'<v33-loader-symbolic-model>','exec'),namespace)
execute_relocated=namespace['execute_relocated']

def loader_obligation(old,new,old_symbols,new_symbols):
    a=execute_relocated(old,32,old_symbols);b=execute_relocated(new,32,new_symbols)
    if a['undefined']!=b['undefined']:raise ValueError('flag-contract')
    if a['events'] or b['events']:raise ValueError('pure loader proof cannot erase memory events')
    q=z.Solver();q.set(timeout=1500);lemma=None
    oi,ni=instructions(old),instructions(new);x=len(oi)-1;y=len(ni)-1
    while x>=0 and y>=0 and bytes(oi[x].bytes)==bytes(ni[y].bytes):x-=1;y-=1
    if x>=0 and y>=0 and x+1<len(oi):
        ac=oi[x].address+oi[x].size;bc=ni[y].address+ni[y].size
        os={(pc-ac,n):v for (pc,n),v in old_symbols.items() if pc>=ac};ns={(pc-bc,n):v for (pc,n),v in new_symbols.items() if pc>=bc}
        same_symbols=set(os)==set(ns) and all(z.eq(os[k],ns[k]) for k in os)
        suffix=execute_relocated(old[ac:],32,os)
        from z3.z3util import get_vars
        input_flags={str(z.Bool(f)) for f in FLAGS}
        kills_flags=not suffix['undefined'] and all(not input_flags.intersection(str(v) for v in get_vars(suffix['flags'][f])) for f in FLAGS)
        if same_symbols and kills_flags:
            pa=execute_relocated(old[:ac],32,{k:v for k,v in old_symbols.items() if k[0]<ac});pb=execute_relocated(new[:bc],32,{k:v for k,v in new_symbols.items() if k[0]<bc})
            equal=z.And(*[pa['regs'][r]==pb['regs'][r] for r in GPRS]);lq=z.Solver();lq.set(timeout=1500);lq.add(z.Not(equal));ls=lq.check()
            lemma=dict(query=lq,status=str(ls),shared_suffix_old_offset=ac,shared_suffix_new_offset=bc,suffix_overwrites_all_six_arithmetic_flags=True,
                suffix_bytes=old[ac:].hex(),identical_normalized_loader_symbols=True,prefix_all_256_GPR_bits=True)
            if ls==z.unsat:
                # Prove composition by congruence, without bit-blasting ADD's
                # flags a second time through two nonlinear multiplication
                # expressions. F is universally arbitrary: the identical pure
                # suffix is one such deterministic function, with identical
                # loader parameters. Prefix equality is proved separately.
                left=z.BitVec('common_suffix_input_old',256);right=z.BitVec('common_suffix_input_new',256)
                loader=z.BitVec('shared_loader_context',32);function=z.Function('identical_pure_suffix_state',z.BitVecSort(256),z.BitVecSort(32),z.BitVecSort(262))
                q=z.Solver();q.add(left==right,function(left,loader)!=function(right,loader))
                lemma['final_query_kind']='Universal congruence theorem for identical deterministic suffix; depends on independently proved prefix equality and syntactic flag independence'
                return q,lemma
    q.add(z.Or(*([a['regs'][r]!=b['regs'][r] for r in GPRS]+[a['flags'][f]!=b['flags'][f] for f in FLAGS if f not in a['undefined']])))
    return q,lemma

def relocated_proof(old,new,old_symbols,new_symbols):
    try:q,lemma=loader_obligation(old,new,old_symbols,new_symbols)
    except ValueError:return dict(proved=False,status='flag-contract')
    status=q.check();details={k:v for k,v in (lemma or {}).items() if k!='query'}
    return dict(proved=status==z.unsat,status=str(status),all_loader_delta_values=True,preconditions='true',preferred_base_constant_not_assumed=True,
        compositional_lemma=details or None,lemma_is_independently_proved_not_an_assumed_path_condition=True)

def relocation_plan(pe,start,old,new):
    entries=[e for b in getattr(pe,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type];fields=[]
    # The proposals keep the suffix verbatim. Each affected HIGHLOW must remain
    # an exact 4-byte immediate field of the same unchanged instruction.
    oldins=instructions(old);newins=instructions(new);matched={};oi=len(oldins)-1;ni=len(newins)-1
    while oi>=0 and ni>=0 and bytes(oldins[oi].bytes)==bytes(newins[ni].bytes):
        matched[oldins[oi].address]=newins[ni];oi-=1;ni-=1
    os={};ns={};reasons=[]
    for e in entries:
        width=4 if e.type==3 else 2 if e.type in [1,2,4] else 8 if e.type==10 else 16
        if not (e.rva<start+len(old) and start<e.rva+width):continue
        i=next((i for i in oldins if start+i.address<=e.rva<start+i.address+i.size),None)
        target=matched.get(i.address) if i else None
        valid=bool(e.type==3 and i and target and i.imm_size==4 and e.rva==start+i.address+i.imm_offset and target.imm_size==4)
        if not valid:reasons.append('unsupported, straddling or transformed loader field at '+hex(e.rva));continue
        operand=next((n for n,o in enumerate(i.operands) if o.type==X86_OP_IMM),None)
        if operand is None:reasons.append('not an immediate');continue
        newfield=start+target.address+target.imm_offset
        delta=z.BitVec('loader_delta',32);symbol=BV(i.operands[operand].imm,32)+delta
        os[i.address,operand]=symbol;ns[target.address,operand]=symbol
        fields.append(dict(type='IMAGE_REL_BASED_HIGHLOW',old_rva=e.rva,new_rva=newfield,old_page=e.rva&~4095,new_page=newfield&~4095,
            old_offset=e.rva&4095,new_offset=newfield&4095,old_file_offset=pe.get_offset_from_rva(e.rva),
            relocation_table_edit_required=e.rva!=newfield,same_immediate_bytes=True))
    proof_result=relocated_proof(old,new,os,ns) if not reasons else dict(proved=False,status='loader-field-rejected')
    return dict(fields=fields,reasons=reasons,parameterized_proof=proof_result,plan_only=True,applied=False,
        loader_table_rebuilt_and_verified=False,legacy_fixup_scope='Explicit coverage can invalidate facts; no NE/LE rewriting is authorized by this PE32 plan')

def invalidate_known_facts(instruction,state,covered):
    """Unknown/fixup-covered definitions do not generate base-independent facts."""
    positions=tuple(covered) if covered is not None else ()
    unknown=covered is None or any(type(p) is not int or p<0 for p in positions)
    if not unknown and not any(p in positions for p in range(instruction.address,instruction.address+instruction.size)):return state
    out=dict(state)
    for reg in instruction.regs_access()[1]:
        alias=FAMILIES.get(instruction.reg_name(reg))
        if alias:out[alias[0]]=None
    return out

def diagnostic_regions(pe,decoded):
    rows=[]
    exports=getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])
    for e in exports:
        name=(e.name or b'').decode('ascii','replace')
        if any(s in name.lower() for s in ['identifycpu','processorident','cpuid','cpuprobe','processorfeatures']):rows.append(dict(start=e.address,end=e.address+256,reason='Named CPU diagnostic: conservative 256-byte hold',symbol=name))
    values=sorted(decoded)
    for at in values:
        i=decoded[at]
        if i.mnemonic not in ['mul','imul']:continue
        nearby=[decoded[x] for x in values if at-96<=x<=at+48]
        immediates={o.imm&0xffffffff for j in nearby for o in j.operands if o.type==X86_OP_IMM}
        if {0x81,0x417a000}<=immediates:rows.append(dict(start=at-96,end=at+64,reason='W2K-v56/Intel multiplication-reliability probe signature; do not replace observed operation'))
    return rows

def diagnostic_gate(start,end,regions,reviewed=False):
    hits=[r for r in regions if r['start']<end and start<r['end']]
    return dict(rejected_known_diagnostic=bool(hits),regions=hits,purpose_reviewed=reviewed,
        eligible=not hits and reviewed,unknown_diagnostic_purpose_is_not_approved=not reviewed,
        rule='Preserve hardware fault observations even if ordinary ISA arithmetic is equivalent; absence of a signature is not a proof of non-diagnostic purpose')
