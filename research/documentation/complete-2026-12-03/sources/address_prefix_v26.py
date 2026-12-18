"""Independent 67 audit: exact encodings, bit-vector EA and implicit classes."""
from prefix_alternatives_v26 import *
from equivalent_encoding_v23 import ea_variants
import re
DEST=ROOT/'prefix-v26/address67'
IMPLICIT={'movsb','movsw','movsd','stosb','stosw','stosd','lodsb','lodsw','lodsd','cmpsb','cmpsw','cmpsd','scasb','scasw','scasd','insb','insw','insd','outsb','outsw','outsd','loop','loope','loopne','jcxz','jecxz','xlatb'}

def variants(raw,mode):
 i=instructions(raw,mode)[0];k=0
 while k<len(raw) and raw[k] in PREFIXES:k+=1
 pre=raw[:k];out={}
 if pre.count(0x67)!=1 or pre.count(0x66)>1 or 0xf2 in pre or 0xf3 in pre:return []
 if i.mnemonic.split()[-1] in IMPLICIT:return []
 def add(code,rule):
  if len(code)!=len(raw) or code==raw:return
  try:q=instructions(code,mode)
  except ValueError:return
  if len(q)!=1 or 0x67 in q[0].prefix:return
  out[code]=dict(bytes=code.hex(),asm=text(q[0]),rule=rule)
 def expand(code,rule):
  add(code,rule)
  if mode==32:
   for q in alu_variants(code):
    if not q['added_redundant_segment_prefix']:add(bytes.fromhex(q['bytes']),rule+'; exact ModR/M/SIB/disp')
   ins=instructions(code,mode)[0]
   if ins.mnemonic=='lea' and ins.addr_size==4 and ins.modrm_offset:
    off=ins.modrm_offset;mr=ins.modrm
    if mr>>6!=3 and mr&7==4:
     sb=code[off+1];scale,index,base=sb>>6,(sb>>3)&7,sb&7
     ds=code[ins.disp_offset:ins.disp_offset+ins.disp_size] if ins.disp_size else b''
     # LEA performs no segment access: unlike MOV, swapping base/index may
     # change the nominal default segment without changing architecture.
     if scale==0 and index!=4 and base!=4 and not (mr>>6==0 and base==5):
      swapped=(base<<3)|index;tail=code[off+2+ins.disp_size:]
      for mm,ss,dd in ea_variants(mr,swapped,ds,4):add(code[:off]+bytes([mm])+(bytes([ss]) if ss is not None else b'')+dd+tail,rule+'; LEA-only base/index swap (no segment access)')
  else:
   q=instructions(code,mode)[0]
   if q.modrm_offset and q.addr_size==2 and q.modrm>>6!=3:
    off=q.modrm_offset;tail=code[off+1+q.disp_size:];disp=code[q.disp_offset:q.disp_offset+q.disp_size] if q.disp_size else b''
    for mr,sb,ds in ea_variants(q.modrm,None,disp,2):add(code[:off]+bytes([mr])+ds+tail,rule+'; native16 explicit displacement')
 clean=pre.replace(b'\x67',b'')+raw[k:]
 if not any(o.type==xc.X86_OP_MEM for o in i.operands):
  if mode==32:expand(clean,'Address prefix unused by explicit register operation')
  op=raw[k]
  if 0x40<=op<=0x4f:add(pre.replace(b'\x67',b'')+bytes([0xff,0xc0+((op>>3)&1)*8+(op&7)]),'Ignored 67: short INC/DEC to FF opcode')
  return list(out.values())
 if i.mnemonic=='lea' and len(i.operands)==2:
  mem=i.operands[1].mem
  if not mem.base and not mem.index:
   value=mem.disp&((1<<(i.addr_size*8))-1)
   try:expand(assemble(f'mov {i.reg_name(i.operands[0].reg)},{value}',mode),'LEA absolute offset to MOV immediate; no data memory access')
   except KsError:pass
 operands=i.op_str
 target={w:f for f,w in WORDS.items()} if mode==32 else WORDS
 # Rewrite only register tokens inside the memory brackets. Operand widths,
 # explicit segments, LOCK and 66 remain unchanged and are proven separately.
 def mem(match):
  return '['+re.sub(r'\b(eax|ebx|ecx|edx|esi|edi|ebp|esp|ax|bx|cx|dx|si|di|bp|sp)\b',lambda q:target.get(q[0],q[0]),match[0][1:-1])+']'
 native=re.sub(r'\[[^\]]+\]',mem,operands)
 if i.mnemonic=='lea' and len(i.operands)==2 and i.operands[0].size==2:
  ea=i.operands[1].mem;terms=[]
  for rid,scale in [(ea.base,1),(ea.index,ea.scale)]:
   if rid:
    name=i.reg_name(rid);name=target.get(name,name);terms.append(name+(f'*{scale}' if scale!=1 else ''))
  # LEA r16 observes only the low16 offset. Normalize an encoded disp16
  # FFFF to -1 (and analogues) before choosing disp8/disp32 encodings.
  disp=((ea.disp+32768)&65535)-32768;expr='+'.join(terms)
  expr+=f'{disp:+d}' if expr else str(disp)
  native=i.reg_name(i.operands[0].reg)+',['+expr+']'
 try:code=assemble(i.mnemonic+' '+native,mode);expand(code,'Native address-size register mapping, EA/segment proof required')
 except (KsError,ValueError):pass
 return list(out.values())

def priority():
 DEST.mkdir(parents=True,exist_ok=True);results=[];tot=collections.Counter()
 for path in sorted((OUT/'source').glob('*')):
  if not path.is_file():continue
  source=path.read_bytes();p,d,protected,reach=decode_lite(source);ends={at+n:at for at,(n,*_) in d.ins.items()};rows=[];counts=collections.Counter()
  for pc in sorted(d.ins):
   i=d[pc]
   if 0x67 not in i.prefix:continue
   counts['prefixed_instructions']+=1
   implicit=i.mnemonic.split()[-1] in IMPLICIT
   if implicit:counts['implicit_requires_restart_model']+=1;rows.append(dict(rva=pc,original=i.bytes.hex(),asm=text(i),status='implicit_not_transformed'));continue
   if pc not in reach:counts['not_rooted']+=1;continue
   back=[];at=pc
   for _ in range(8):
    if at in protected or at not in ends:break
    q=d[ends[at]]
    try:execute(bytes(q.bytes))
    except (ValueError,z.Z3Exception):break
    back.insert(0,q);at=q.address
   context=b''.join(bytes(q.bytes) for q in back);opts=variants(bytes(i.bytes),32)
   if not opts:counts['no_exact_size_alternative']+=1
   for o in opts:
    proof=equivalent(context+bytes(i.bytes),context+bytes.fromhex(o['bytes']));counts['proved' if proof['proved'] else 'rejected']+=1
    rows.append(dict(module=path.name,rva=pc,original=i.bytes.hex(),replacement=o['bytes'],original_asm=text(i),new_asm=o['asm'],rule=o['rule'],context_rva=pc-len(context),context=context.hex(),proof=proof,status='proved_not_admitted' if proof['proved'] else 'rejected',installed=False,remaining_gates=['all references and relocations','actual encoded timing','segment limit and fault/debug testing','mode/CPU initialization selection']))
  result=dict(module=path.name,sha256=core.sha(source),counts=dict(counts),candidates=rows);(DEST/(path.name+'.json')).write_text(json.dumps(result,indent=2)+'\n');results.append(result);tot.update(counts);print(path.name,dict(counts),flush=True)
 (DEST/'priority-summary.json').write_text(json.dumps(dict(counts=dict(tot),modules=len(results),installed=0,complete=True,scope='Bounded priority audit. Memory event width, order, atomicity, segment and offset must match at every boundary. Implicit operations are classified separately and never widened automatically.'),indent=2)+'\n')

def regressions():
 DEST.mkdir(parents=True,exist_ok=True);cases=[]
 tests=[
  ('BX+SI zero uppers still wraps','mov ebx,65535;mov esi,1;','678b00','8b0433',False),
  ('BX+SI bounded sum fits','and ebx,32767;and esi,32767;','678b00','8b0433',True),
  ('Unknown upper halves','', '678b00','8b0433',False),
  ('BP+SI keeps SS','and ebp,32767;and esi,32767;','678b02','8b443500',False),
  ('BP+SI exact size cannot fit SIB zero disp','and ebp,32767;and esi,32767;','678b4200','8b443500',True),
  ('BP as SIB index changes default segment','and ebp,32767;and esi,32767;','678b4200','8b442e00',False),
  ('Absolute16 to moffs32','', '678b064050','a140500000',True),
  ('LEA source wrap matters','mov ebx,65535;mov esi,1;','678d00','8d0433',False),
  ('67 ignored register INC','', '6740','ffc0',True),
 ]
 for name,prefix,old,new,want in tests:
  pre=assemble(prefix,32) if prefix else b'';proof=equivalent(pre+bytes.fromhex(old),pre+bytes.fromhex(new));assert proof['proved']==want,(name,proof);cases.append(dict(name=name,prefix=pre.hex(),old=old,new=new,expected_equivalent=want,proof=proof))
 # Permanent negative controls for implicit operands. No precondition based
 # only on initially zero upper halves discharges progress/wrap semantics.
 si=z.BitVec('ESI',32);di=z.BitVec('EDI',32);cx=z.BitVec('ECX',32)
 for name,old,new,condition in [
  ('MOVSB forward SI=FFFF wraps',z.ZeroExt(16,z.Extract(15,0,si+1)),si+1,si==65535),
  ('MOVSB backward SI=0 wraps',z.ZeroExt(16,z.Extract(15,0,si-1)),si-1,si==0),
  ('STOSD DI=FFFE wraps',z.ZeroExt(16,z.Extract(15,0,di+4)),di+4,di==65534),
  ('LOOP CX=0 preserves upper but wraps low word',z.ZeroExt(16,z.Extract(15,0,cx-1)),cx-1,cx==0),
  ('JCXZ versus JECXZ',z.Extract(15,0,cx)==0,cx==0,cx==0x10000),
  ('XLAT BX+AL wraps',z.ZeroExt(16,z.Extract(15,0,si+255)),si+255,si==65500),
 ]:
  s=z.Solver();s.add(condition,old!=new);assert s.check()==z.sat;cases.append(dict(name=name,expected_equivalent=False,counterexample=str(s.model()),implicit=True))
 (DEST/'regressions.json').write_text(json.dumps(dict(passed=True,cases=cases,limits='Implicit controls prove rejection; they do not certify a REP restart implementation. All such changes remain uninstalled.'),indent=2)+'\n');print('Address-prefix positive/negative controls passed',len(cases),flush=True)

if __name__=='__main__':
 if len(sys.argv)>1 and sys.argv[1]=='regressions':regressions()
 else:priority()
