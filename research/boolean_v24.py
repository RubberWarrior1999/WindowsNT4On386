"""Register-only Boolean SSA, 8/16/32-bit writes and explicit undefined flags.

No memory operation or LOCK instruction is modeled as a removable pure value.
SMT proves all 256 GPR bits. Flag obligations are discharged by the CFG caller.
"""
from arithmetic_lite_v23 import *
import functools
from functools import reduce
if not (ROOT/'tools/python/z3').exists():sys.path.insert(0,str(ROOT.parent/'server2003-arithmetic-v13/tools'))
import z3 as z
from keystone import KsError
GPRS=('eax','ebx','ecx','edx','esi','edi','ebp','esp')
FAMILIES={r:(r,0) for r in GPRS}
for full,word in zip(GPRS,['ax','bx','cx','dx','si','di','bp','sp']):FAMILIES[word]=(full,0)
for full,lo,hi in [('eax','al','ah'),('ebx','bl','bh'),('ecx','cl','ch'),('edx','dl','dh')]:FAMILIES[lo]=(full,0);FAMILIES[hi]=(full,8)
OPS={'mov','movzx','movsx','and','or','xor','not','test','cmp','bswap','bt','bts','btr','btc','xchg','clc','stc','cmc'}
BV=lambda x,n:z.BitVecVal(x&((1<<n)-1),n)
MD=Cs(CS_ARCH_X86,CS_MODE_32);MD.detail=True

def decode(raw):return list(MD.disasm(raw,0))

@functools.lru_cache(maxsize=8192)
def model(raw):
    regs={r:z.BitVec(r,32) for r in GPRS};flags={f:z.Bool(f) for f in FLAGS};undefined=set()
    def read(i,o):
        if o.type==X86_OP_IMM:return BV(o.imm,o.size*8)
        if o.type!=X86_OP_REG:raise ValueError('memory access')
        name=i.reg_name(o.reg)
        if name not in FAMILIES:raise ValueError('non-GPR')
        family,shift=FAMILIES[name]
        return regs[family] if shift==0 and o.size==4 else z.Extract(shift+o.size*8-1,shift,regs[family])
    def write(i,o,v):
        family,shift=FAMILIES[i.reg_name(o.reg)];width=o.size*8
        if family=='esp':raise ValueError('ESP mutation')
        parts=[]
        if shift+width<32:parts.append(z.Extract(31,shift+width,regs[family]))
        parts.append(v)
        if shift:parts.append(z.Extract(shift-1,0,regs[family]))
        regs[family]=z.Concat(*parts) if len(parts)>1 else parts[0]
    def put(f,v):flags[f]=v;undefined.discard(f)
    def szp(v):
        put('ZF',v==0);put('SF',z.Extract(v.size()-1,v.size()-1,v)==1)
        put('PF',z.Not(reduce(z.Xor,[z.Extract(j,j,v)==1 for j in range(8)])))
    ins=decode(raw)
    if sum(i.size for i in ins)!=len(raw):raise ValueError('incomplete decoding')
    for i in ins:
        op=i.mnemonic;a=i.operands
        if op=='lea':
            if i.addr_size!=4 or len(a)!=2 or a[0].type!=X86_OP_REG or a[0].size!=4 or a[1].type!=xc.X86_OP_MEM or any(q not in (0,0x66) for q in i.prefix):raise ValueError('unsupported LEA form')
            memory=a[1].mem;v=BV(memory.disp,32)
            for rid,scale in [(memory.base,1),(memory.index,memory.scale)]:
                if rid:
                    name=i.reg_name(rid)
                    if name not in GPRS:raise ValueError('non-GPR LEA address')
                    v=v+regs[name]*scale
            write(i,a[0],v);continue
        if op not in OPS or any(o.type not in (X86_OP_REG,X86_OP_IMM) for o in a):raise ValueError('faulting/unsupported opcode')
        if any(q not in (0,0x66) for q in i.prefix):raise ValueError('LOCK/segment/address prefix')
        if op in ('clc','stc','cmc'):
            put('CF',z.BoolVal(op=='stc') if op!='cmc' else z.Not(flags['CF']));continue
        x=read(i,a[0]);width=x.size();y=read(i,a[1]) if len(a)>1 else None
        if y is not None and y.size()!=width and op not in ('movzx','movsx'):
            y=z.Extract(width-1,0,y) if y.size()>width else z.SignExt(width-y.size(),y)
        if op=='mov':write(i,a[0],y)
        elif op in ('movzx','movsx'):write(i,a[0],(z.ZeroExt if op=='movzx' else z.SignExt)(width-y.size(),y))
        elif op=='xchg':write(i,a[0],y);write(i,a[1],x)
        elif op=='not':write(i,a[0],~x)
        elif op=='bswap':
            if width!=32:raise ValueError('undefined BSWAP width')
            write(i,a[0],z.Concat(*[z.Extract(j+7,j,x) for j in range(0,32,8)]))
        elif op in ('and','or','xor','test'):
            v=(x&y) if op in ('and','test') else x|y if op=='or' else x^y
            if op!='test':write(i,a[0],v)
            szp(v);put('CF',z.BoolVal(False));put('OF',z.BoolVal(False));undefined.add('AF')
        elif op=='cmp':
            v=x-y;szp(v);put('CF',z.ULT(x,y))
            put('OF',z.And(z.Extract(width-1,width-1,x)!=z.Extract(width-1,width-1,y),z.Extract(width-1,width-1,v)!=z.Extract(width-1,width-1,x)))
            put('AF',z.Extract(4,4,x^y^v)==1)
        elif op in ('bt','bts','btr','btc'):
            mask=BV(1,width)<<(y&BV(width-1,width));put('CF',(x&mask)!=0)
            # Conservative later x86 contract: only CF and unchanged ZF have
            # portable defined values; other flags need an explicit overwrite.
            undefined.update(['OF','SF','AF','PF'])
            if op!='bt':write(i,a[0],x|mask if op=='bts' else x&~mask if op=='btr' else x^mask)
    return regs,flags,undefined

def unsat(expr):
    expr=z.simplify(expr)
    if z.is_false(expr):return True
    solver=z.Solver();solver.set(timeout=1000);solver.add(expr);return solver.check()==z.unsat

@functools.lru_cache(maxsize=50000)
def prove(old,new):
    a,af,au=model(old);b,bf,bu=model(new)
    if not unsat(z.Or(*[a[r]!=b[r] for r in GPRS])):return None
    needed=[f for f in FLAGS if f in au|bu or not unsat(af[f]!=bf[f])]
    return dict(solver='Z3 '+z.get_version_string(),GPR_inequivalence='UNSAT',all_256_GPR_bits=True,flags_requiring_kill=needed,old_undefined=sorted(au),new_undefined=sorted(bu))

def asm(text):return core.assemble(text,0) if text.strip() else b''
def text(i):return i.mnemonic+' '+i.op_str

def proposals(ins):
    raw=b''.join(bytes(i.bytes) for i in ins);seen={raw};answer=[]
    def add(identity,body):
        try:
            new=asm(body)
            if new in seen or len(new)>=len(raw):return
            seen.add(new);proof=prove(raw,new)
        except (ValueError,z.Z3Exception,KsError):
            # An unencodable/unsupported proposal is not a proved rewrite.
            return
        if proof:answer.append(dict(identity=identity,new_bytes=new.hex(),new_asm=[text(i) for i in decode(new)],bytes_saved=len(raw)-len(new),proof=proof))
    for n in range(len(ins)):add('symbolic redundancy / auxiliary-register-aware deletion',';'.join(text(i) for j,i in enumerate(ins) if j!=n))
    first,last=ins[0],ins[-1]
    if len(ins)==2 and first.mnemonic==last.mnemonic and first.mnemonic in ('not','bswap') and first.op_str==last.op_str:add('double complement / inverse byte permutation','')
    if len(ins)==2 and first.mnemonic==last.mnemonic and first.mnemonic in ('and','or','xor'):
        a,b=first.operands,last.operands
        if a[0].type==b[0].type==X86_OP_REG and a[1].type==b[1].type==X86_OP_IMM and a[0].reg==b[0].reg:
            v=a[1].imm&b[1].imm if first.mnemonic=='and' else a[1].imm|b[1].imm if first.mnemonic=='or' else a[1].imm^b[1].imm
            add('combined masks / associativity / XOR cancellation',f'{first.mnemonic} {first.reg_name(a[0].reg)}, {v&((1<<(a[0].size*8))-1)}')
    if len(ins)==3 and first.mnemonic==last.mnemonic and first.op_str==last.op_str:
        mid=ins[1];a=mid.operands
        if first.mnemonic in ('not','bswap') and mid.mnemonic in ('and','or','xor') and a[0].type==X86_OP_REG and a[1].type==X86_OP_IMM and a[0].reg==first.operands[0].reg:
            width=a[0].size*8;mask=(1<<width)-1;v=a[1].imm&mask;op=mid.mnemonic
            if first.mnemonic=='not' and op!='xor':op={'and':'or','or':'and'}[op];v=~v&mask
            elif first.mnemonic=='bswap':v=int.from_bytes(v.to_bytes(4,'little'),'big')
            add('De Morgan / BSWAP-mask conjugation',f'{op} {mid.reg_name(a[0].reg)}, {v}')
    # Canonical per-bit affine mask form discovers equivalent constants and
    # non-adjacent manipulations with MOV temporaries, not just literal templates.
    try:
        regs,_,_=model(raw)
        changed=[r for r in GPRS if not z.eq(z.simplify(regs[r]),z.BitVec(r,32))]
        if len(changed)==1:
            r=changed[0];expr=regs[r];var=z.BitVec(r,32)
            zero=z.simplify(z.substitute(expr,(var,BV(0,32))));ones=z.simplify(z.substitute(expr,(var,BV(-1,32))))
            if z.is_bv_value(zero) and z.is_bv_value(ones):
                a,b=zero.as_long(),ones.as_long();keep=a^b;flip=a
                if keep==0:add('domination / constant bit-vector',f'mov {r},{flip}')
                if keep==0xffffffff:
                    add('identity / XOR normal form',f'xor {r},{flip}' if flip else '')
                    if flip==0xffffffff:add('complement normal form',f'not {r}')
                if flip==0:add('mask normal form',f'and {r},{keep}')
                if keep==(~flip&0xffffffff):add('mask absorption / OR normal form',f'or {r},{flip}')
                add('factored bit-vector mask',f'and {r},{keep};xor {r},{flip}')
    except (ValueError,z.Z3Exception):pass
    answer+=advanced_proposals(ins)
    return answer

def advanced_proposals(ins):
    """Partial-register synthesis and factorizations using restorable scratch.

    A temporary is never assumed dead: its final 32-bit value is proved too.
    """
    raw=b''.join(bytes(i.bytes) for i in ins);answer=[];seen={raw}
    def add(identity,body):
        try:
            new=asm(body)
            if new in seen or len(new)>=len(raw):return
            seen.add(new);proof=prove(raw,new)
        except (ValueError,z.Z3Exception,KsError):return
        if proof:answer.append(dict(identity=identity,new_bytes=new.hex(),new_asm=[text(i) for i in decode(new)],bytes_saved=len(raw)-len(new),proof=proof))
    try:regs,_,_=model(raw)
    except ValueError:return answer
    def operand(expr):
        expr=z.simplify(expr)
        if z.is_bv_value(expr):return hex(expr.as_long())
        return next((r for r in GPRS if z.eq(expr,z.BitVec(r,32))),None)
    for dest in GPRS[:-1]:
        expr=z.simplify(regs[dest]);var=z.BitVec(dest,32)
        if z.eq(expr,var):continue
        # MOVZX replaces value-equivalent zero/mask constructions; the proof
        # still requires the logical producer's flags to die before any fault.
        for source in GPRS:
            for width,alias in [(16,source[1:]),(8,source[1]+'l' if source in ['eax','ebx','ecx','edx'] else None)]:
                if alias and z.eq(expr,z.simplify(z.ZeroExt(32-width,z.Extract(width-1,0,z.BitVec(source,32))))):
                    add('zero extension / partial-register mask',f'movzx {dest},{alias}')
        zero=z.simplify(z.substitute(expr,(var,BV(0,32))));ones=z.simplify(z.substitute(expr,(var,BV(-1,32))))
        if z.is_bv_value(zero) and z.is_bv_value(ones):
            a,b=zero.as_long(),ones.as_long();keep=a^b
            slots=[(0xffff0000,0,16,dest[1:])]
            if dest in ['eax','ebx','ecx','edx']:slots += [(0xffffff00,0,8,dest[1]+'l'),(0xffff00ff,8,8,dest[1]+'h')]
            for mask,shift,width,alias in slots:
                if keep==mask and not a&mask:add('mask domination / partial-register constant',f'mov {alias},{(a>>shift)&((1<<width)-1)}')
        # (x & a) | (x & b), the dual law, and GF(2) XOR factoring.
        factor_expr=regs[dest]
        kind=factor_expr.decl().kind();inner={z.Z3_OP_BOR:z.Z3_OP_BAND,z.Z3_OP_BAND:z.Z3_OP_BOR,z.Z3_OP_BXOR:z.Z3_OP_BAND}.get(kind)
        if inner is None or factor_expr.num_args()!=2:continue
        left,right=factor_expr.children()
        if left.decl().kind()!=inner or right.decl().kind()!=inner or left.num_args()!=2 or right.num_args()!=2:continue
        for common in left.children():
            if not z.eq(common,var) or not any(z.eq(common,c) for c in right.children()):continue
            a=next((c for c in left.children() if not z.eq(c,common)),common);b=next((c for c in right.children() if not z.eq(c,common)),common)
            aa,bb=operand(a),operand(b)
            if aa is None or bb is None:continue
            combine={z.Z3_OP_BOR:'or',z.Z3_OP_BAND:'and',z.Z3_OP_BXOR:'xor'}[kind];apply='and' if inner==z.Z3_OP_BAND else 'or'
            for scratch in GPRS[:-1]:
                if scratch==dest:continue
                restore=operand(regs[scratch])
                if restore is None or restore in [scratch,dest]:continue
                add('distributivity / factorization with fully restored auxiliary register',f'mov {scratch},{aa};{combine} {scratch},{bb};{apply} {dest},{scratch};mov {scratch},{restore}')
    return answer

def cycles386(ins):
    if any(i.mnemonic=='bswap' for i in ins):return None
    return sum(3 if i.mnemonic in ('bt','movzx','movsx','xchg') else 6 if i.mnemonic in ('bts','btr','btc') else 2 for i in ins)
