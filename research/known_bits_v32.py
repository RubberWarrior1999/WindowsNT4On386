"""Conservative bit masks over SSA expressions. Unknown is never a proof."""
from superopt_model_v32 import *
from dataclasses import dataclass
@dataclass(frozen=True)
class Bits:
 width:int
 zero:int=0
 one:int=0
 @property
 def mask(self):return (1<<self.width)-1
 @property
 def minimum(self):return self.one
 @property
 def maximum(self):return self.mask^self.zero
 def report(self):return dict(width=self.width,known_zero=hex(self.zero),known_one=hex(self.one),unsigned_min=self.minimum,unsigned_max=self.maximum)

@functools.lru_cache(maxsize=24000)
def known(expr):
 expr=z.simplify(expr);w=expr.size();mask=(1<<w)-1;k=expr.decl().kind();args=expr.children()
 if z.is_bv_value(expr):v=expr.as_long();return Bits(w,mask^v,v)
 if not args:return Bits(w)
 a=[known(v) for v in args if z.is_bv(v)]
 if k==z.Z3_OP_EXTRACT:
  hi,lo=expr.decl().params();return Bits(w,(a[0].zero>>lo)&mask,(a[0].one>>lo)&mask)
 if k==z.Z3_OP_CONCAT:
  zero=one=0
  for v in a:zero=(zero<<v.width)|v.zero;one=(one<<v.width)|v.one
  return Bits(w,zero,one)
 if k in [z.Z3_OP_ZERO_EXT,z.Z3_OP_SIGN_EXT]:
  v=a[0];extra=mask^v.mask
  return Bits(w,v.zero|(extra if k==z.Z3_OP_ZERO_EXT or v.zero&(1<<(v.width-1)) else 0),v.one|(extra if k==z.Z3_OP_SIGN_EXT and v.one&(1<<(v.width-1)) else 0))
 if k==z.Z3_OP_BNOT:return Bits(w,a[0].one,a[0].zero)
 if k in [z.Z3_OP_BAND,z.Z3_OP_BOR,z.Z3_OP_BXOR]:
  v=a[0]
  for q in a[1:]:
   if k==z.Z3_OP_BAND:v=Bits(w,v.zero|q.zero,v.one&q.one)
   elif k==z.Z3_OP_BOR:v=Bits(w,v.zero&q.zero,v.one|q.one)
   else:v=Bits(w,(v.zero&q.zero)|(v.one&q.one),(v.zero&q.one)|(v.one&q.zero))
  return v
 if k in [z.Z3_OP_BSHL,z.Z3_OP_BLSHR,z.Z3_OP_BASHR] and z.is_bv_value(args[1]):
  v=a[0];n=min(args[1].as_long(),w)
  if not n:return v
  if k==z.Z3_OP_BSHL:return Bits(w,((v.zero<<n)|((1<<n)-1))&mask,(v.one<<n)&mask)
  fill=mask^((1<<(w-n))-1)
  return Bits(w,(v.zero>>n)|(fill if k==z.Z3_OP_BLSHR or v.zero&(1<<(w-1)) else 0),(v.one>>n)|(fill if k==z.Z3_OP_BASHR and v.one&(1<<(w-1)) else 0))
 if k==z.Z3_OP_BADD:
  v=a[0]
  for q in a[1:]:v=add_bits(v,q)
  return v
 if k==z.Z3_OP_BSUB:return add_bits(a[0],add_bits(Bits(w,a[1].one,a[1].zero),Bits(w,mask^1,1)))
 if k==z.Z3_OP_BNEG:return add_bits(Bits(w,a[0].one,a[0].zero),Bits(w,mask^1,1))
 return Bits(w)

def add_bits(a,b):
 assert a.width==b.width;carry={0};zero=one=0
 for i in range(a.width):
  values=lambda v: {0} if v.zero&(1<<i) else {1} if v.one&(1<<i) else {0,1}
  sums={x+y+c for x in values(a) for y in values(b) for c in carry};bits={v&1 for v in sums};carry={v>>1 for v in sums}
  if bits=={0}:zero|=1<<i
  if bits=={1}:one|=1<<i
 return Bits(a.width,zero,one)
