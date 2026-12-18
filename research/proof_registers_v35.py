"""Independent v35 admission for register XCHG; v32/v34 gates untouched."""
from superopt_v34 import *
from superopt_v32 import SUPPORTED
from cache_cas_v35 import OUT
import inspect

def pure35(raw,mode=32):
    for i in instructions(raw,mode):
        if i.mnemonic not in SUPPORTED|{'xchg'}:raise ValueError('Unsupported v35 opcode '+i.mnemonic)
        if any(i.reg_name(r) in ['esp','sp'] for r in i.regs_access()[1]):raise ValueError('Stack-pointer mutation')
        if i.mnemonic!='lea' and any(o.type==3 for o in i.operands):raise ValueError('Independent memory/atomic backend required')
        if any(p in [0xf0,0xf2,0xf3] for p in i.prefix):raise ValueError('Atomic/REP prefix not admitted')
    return execute(raw,mode)

_scope=dict(prove34.__globals__,pure=pure35,DEST=OUT)
exec(compile(inspect.getsource(prove34),'<v35 independent register XCHG admission>','exec'),_scope)

def prove_xchg(old,new):
    p=_scope['prove34'](old,new,export=True)
    for field in ['SMT_file','lemma_file']:
        if field in p:p[field]=str(OUT/p[field])
    return p
