"""LEA -> MOV synthesis. Never emits a memory MOV or redundant padding."""
from prefix_alternatives_v26 import *
DEST=ROOT/'lea-mov-v28'
ORDER=['eax','ecx','edx','ebx','esp','ebp','esi','edi']
instructions=functools.lru_cache(maxsize=16000)(instructions)

@functools.lru_cache(maxsize=6000)
def after_step(context,raw,mode):
 before=execute(context,mode);step=execute(raw,mode)
 assert not step['events'],'This pure-register proof cannot erase a memory access'
 bindings=[(z.BitVec(r,32),before['regs'][r]) for r in GPRS]+[(z.Bool(f),before['flags'][f]) for f in FLAGS]
 dest=FAMILIES[instructions(raw,mode)[0].reg_name(instructions(raw,mode)[0].operands[0].reg)][0]
 for r in GPRS:
  if r!=dest:assert z.eq(step['regs'][r],z.BitVec(r,32))
 assert all(z.eq(step['flags'][f],z.Bool(f)) for f in FLAGS),'Pure instruction must preserve every modeled flag'
 result=dict(before['regs']);result[dest]=z.simplify(z.substitute(step['regs'][dest],*bindings));return result

@functools.lru_cache(maxsize=5000)
def concrete_prefix_states(context,raw,mode):
 from z3.z3util import get_vars
 before=execute(context,mode)['regs'];i=instructions(raw,mode)[0];dest=FAMILIES[i.reg_name(i.operands[0].reg)][0];value=after_step(context,raw,mode)[dest];variables=sorted(get_vars(z.Concat(*list(before.values()),value)),key=str);result=[]
 for salt in range(3):
  bindings=[];witness={}
  for n,v in enumerate(variables):
   number=(0 if salt==0 else 0xffffffff if salt==2 else 0x10203041+(n+1)*0x11223345)&((1<<v.size())-1);bindings.append((v,BV(number,v.size())));witness[str(v)]=str(number)
  regs={r:z.simplify(z.substitute(expr,*bindings)).as_long() for r,expr in before.items()};expected=z.simplify(z.substitute(value,*bindings)).as_long();result.append((regs,expected,witness))
 return result

def concrete_disproof(context,raw,new,mode):
 i=instructions(new,mode)[0];dest,shift=FAMILIES[i.reg_name(i.operands[0].reg)];width=i.operands[0].size*8;src=i.operands[1]
 for before,expected,witness in concrete_prefix_states(context,raw,mode):
  if src.type==X86_OP_IMM:value=src.imm
  else:
   family,offset=FAMILIES[i.reg_name(src.reg)];bits=src.size*8;value=(before[family]>>offset)&((1<<bits)-1)
   if i.mnemonic=='movsx' and value&(1<<(bits-1)):value-=1<<bits
  value&=(1<<width)-1;mask=((1<<width)-1)<<shift;actual=(before[dest]&(~mask&0xffffffff))|(value<<shift)
  if actual!=expected:return dict(proved=False,reason='concrete counterexample in predecessor-state overapproximation',counterexample=witness,scope='Actual supported prefix evaluated under explicit inputs; no claim of a nonfaulting Windows path')
 return None

def pure_step_proof(context,old,new,mode,strict=True):
 try:
  oi,ni=instructions(old,mode),instructions(new,mode)
  if len(oi)!=1 or len(ni)!=1 or oi[0].mnemonic!='lea' or ni[0].mnemonic not in ['mov','movzx','movsx']:raise ValueError('Not a pure LEA/MOV pair')
  if strict and len(old)!=len(new):return dict(proved=False,reason='instruction boundaries differ')
  a,b=after_step(context,old,mode),after_step(context,new,mode)
 except (ValueError,z.Z3Exception) as e:return dict(proved=False,reason='model unsupported',detail=str(e))
 diff=z.simplify(z.Or(*[a[r]!=b[r] for r in GPRS]))
 if not z.is_false(diff):
  from z3.z3util import get_vars
  variables=sorted(get_vars(diff),key=str)
  for salt in [0,1]:
   values=[];witness={}
   for n,v in enumerate(variables):
    number=0 if salt==0 else (0x10203041+(n+1)*0x11223345)&((1<<v.size())-1);values.append((v,BV(number,v.size())));witness[str(v)]=str(number)
   if z.is_true(z.simplify(z.substitute(diff,*values))):return dict(proved=False,reason='concrete counterexample in predecessor-state overapproximation',counterexample=witness,scope='Model counterexample; no claim that a random memory/pointer input is a nonfaulting Windows path')
 s=z.Solver();s.set(timeout=1000);s.add(diff);result=s.check()
 if result==z.sat:return dict(proved=False,reason='architectural counterexample',counterexample={str(d):str(s.model()[d]) for d in s.model().decls()})
 if result!=z.unsat:return dict(proved=False,reason='solver resource limit')
 return dict(proved=True,reason='UNSAT all 256 GPR bits after changed pure instruction; every preceding instruction remains identical',flags='LEA and register/immediate MOV preserve all flags; unchanged prefix retains its defined/undefined flags',boundaries='Unchanged prefix plus identical single-instruction length' if strict else 'Value only; changed length is not admitted',no_data_access=True,solver=z.get_version_string(),initial_state_constraints='No invented input constraints; actual supported prefix transforms arbitrary initial state')

def mov_register(dest,src,width,mode):
 pre=b'\x66' if width!=mode else b'';d,s=ORDER.index(dest),ORDER.index(src)
 return [pre+bytes([0x8b,0xc0|(d<<3)|s]),pre+bytes([0x89,0xc0|(s<<3)|d])]

def mov_immediate(dest,value,width,mode):
 pre=b'\x66' if width!=mode else b'';d=ORDER.index(dest);imm=(value&((1<<width)-1)).to_bytes(width//8,'little')
 return [pre+bytes([0xb8+d])+imm,pre+bytes([0xc7,0xc0+d])+imm]

def options(raw,mode=32,context=b'',include_shorter=False,deep=False):
 i=instructions(raw,mode)[0]
 if i.mnemonic!='lea' or len(i.operands)!=2:return []
 dest=FAMILIES[i.reg_name(i.operands[0].reg)][0];width=i.operands[0].size*8;mem=i.operands[1].mem;out={}
 def add(code,kind):
  if len(code)!=len(raw) and not (include_shorter and len(code)<len(raw)):return
  try:q=instructions(code,mode)
  except ValueError:return
  if len(q)!=1 or q[0].mnemonic not in ['mov','movzx','movsx']:return
  if any(o.type==xc.X86_OP_MEM for o in q[0].operands):raise AssertionError('LEA must never become a memory access')
  out[code]=dict(bytes=code.hex(),asm=text(q[0]),kind=kind,size=len(code),same_size=len(code)==len(raw),potential_bytes_saved=len(raw)-len(code),source_default_mode=mode)
 value=None;sources=set()
 if not mem.base and not mem.index:
  value=(mem.disp&((1<<(i.addr_size*8))-1))&((1<<width)-1)
  for code in mov_immediate(dest,value,width,mode):add(code,'absolute LEA to MOV immediate')
 if mem.disp==0 and ((bool(mem.base) and not mem.index) or (not mem.base and bool(mem.index) and mem.scale==1)):
  src=i.reg_name(mem.base or mem.index);sources.add(FAMILIES[src][0])
 if deep:
  sources=set(GPRS)
  try:
   val=after_step(context,raw,mode)[dest]
   for w in [16,32]:
    part=z.simplify(z.Extract(w-1,0,val)) if w<32 else val
    if z.is_bv_value(part):
     for code in mov_immediate(dest,part.as_long(),w,mode):add(code,'constant/correlated EA resolved by actual predecessor model, including partial constant bits')
  except (ValueError,z.Z3Exception):pass
 for src in sources:
  for w in ([width,48-width] if deep else [width]):
   for code in mov_register(dest,src,w,mode):add(code,'register copy; full/partial-state proof required')
  # Address16 LEA to a full32 destination zero-extends; MOVZX can implement
  # this without asserting that the source high half was previously zero.
  if width==32 or deep:
   for w in ([width,48-width] if deep else [32]):
    pre=b'\x66' if w!=mode else b'';d=ORDER.index(dest);s=ORDER.index(src)
    if w==32:
     for opcode in [0xb7,0xbf]:add(pre+bytes([15,opcode,0xc0|(d<<3)|s]),'word extension; exact full-register proof required')
    if deep:
     for byte in ([s,s+4] if s<4 else []):
      for opcode in [0xb6,0xbe]:add(pre+bytes([15,opcode,0xc0|(d<<3)|byte]),'byte extension; exact full-register proof required')
 return list(out.values())

def prove_options(raw,mode=32,context=b'',deep=False,include_shorter=False):
 rows=[]
 for q in options(raw,mode,context,include_shorter,deep):
  new=bytes.fromhex(q['bytes'])
  if q['same_size']:
   try:proof=concrete_disproof(context,raw,new,mode) or pure_step_proof(context,raw,new,mode)
   except (ValueError,z.Z3Exception):proof=pure_step_proof(context,raw,new,mode)
  else:proof=pure_step_proof(context,raw,new,mode)
  if not q['same_size']:
   # Separate value proof from strict boundary proof: shorter forms cannot
   # be installed merely because their final value matches.
   value_only=pure_step_proof(context,raw,new,mode,strict=False)['proved']
  else:value_only=proof['proved']
  rows.append(dict(**q,proof=proof,value_only_equivalent=value_only,installed=False))
 return rows
