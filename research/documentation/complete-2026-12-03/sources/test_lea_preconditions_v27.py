"""Exact sufficient/necessary condition and permanent counterexamples."""
from lea_preconditions_v27 import *

def main():
 DEST.mkdir(exist_ok=True);x,y=z.BitVecs('X Y',32);rows=[]
 for disp in [0,1,-1,127,-128,32767,-32768,65535]:
  total=x+y+disp;old=z.ZeroExt(16,z.Extract(15,0,total));condition=z.ULE(total,BV(65535,32));s=z.Solver();s.add(z.Xor(old==total,condition));assert s.check()==z.unsat
  witness=z.Solver();witness.add(condition);assert witness.check()==z.sat
  rows.append(dict(disp=disp,exact_weakest_condition='unsigned32(X+Y+D) <= 65535',necessary_and_sufficient_UNSAT=True,satisfiable=True,allows_nonzero_input_high_halves=True,allows_modulo32_correlations=True))
 cases=[]
 for name,prefix,old,new,want in [
  ('MOVZX both sources alone is insufficient','movzx ebx,bx;movzx esi,si;','678d00','8d0433',False),
  ('AND FFFF both sources alone is insufficient','and ebx,65535;and esi,65535;','678d00','8d0433',False),
  ('AND 7FFF bounds sum','and ebx,32767;and esi,32767;','678d00','8d0433',True),
  ('SHR17 bounds sum','shr ebx,17;shr esi,17;','678d00','8d0433',True),
  ('Sign extensions alone are insufficient','movsx ebx,bx;movsx esi,si;','678d00','8d0433',False),
  ('Partial MOV without zeroing is insufficient','mov bx,123;mov si,456;','678d00','8d0433',False),
  ('Zeroing then partial MOV is sufficient','xor ebx,ebx;xor esi,esi;mov bx,123;mov si,456;','678d00','8d0433',True),
  ('Correlated nonzero high halves cancel modulo32','mov ebx,0xffff0000;mov esi,0x10000;','678d00','8d0433',True),
  ('Changing displacement is invalid','mov ebx,0x10004;','678d47f8','8d442300',False),
  ('MOV memory needs the same bounded sum','and ebx,32767;and esi,32767;','678b00','8b0433',True),
  ('MOVZX memory preserves word access','and ebx,65535;','670fb707','0fb74300',True),
  ('MOVSX memory preserves word access','and ebx,65535;','670fbf07','0fbf4300',True),
  ('MOV byte preserves partial destination','and ebx,65535;','678a27','8a6300',True),
  ('LOCK memory preserves atomicity under bounded sum','and ebx,32767;and esi,32767;','f067ff00','f0ff0433',True),
  ('Equal offsets do not excuse DS/SS change','and ebp,32767;and esi,32767;','678b4200','8b442e00',False),
 ]:
  pre=assemble(prefix,32);proof=equivalent(pre+bytes.fromhex(old),pre+bytes.fromhex(new));assert proof['proved']==want,(name,proof);cases.append(dict(name=name,prefix=pre.hex(),old=old,new=new,expected_equivalent=want,proof=proof))
 # Same negative displacement, same individual length, with and without the
 # range needed to keep the complete result zero-extended rather than FFFFxxxx.
 for name,prefix,want in [('disp -8 succeeds for X=10004h','mov ebx,0x10004;',True),('disp -8 fails for X=4','mov ebx,4;',False)]:
  pre=assemble(prefix,32);proof=equivalent(pre+bytes.fromhex('678d47f8'),pre+bytes.fromhex('8d4423f8'));assert proof['proved']==want;cases.append(dict(name=name,prefix=pre.hex(),old='678d47f8',new='8d4423f8',proof=proof))
 # A real branch path: CMP/JAE reject path is excluded by original control
 # flow, not by an invented input assumption. The opposite branch remains a
 # counterexample if it also reaches the candidate.
 from lea_preconditions_v27 import path_proof
 prefix=assemble('cmp ebx,32767',32);md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;cmp=next(md.disasm(prefix,0));jraw=assemble('ja 100',32);jump=next(md.disasm(jraw,len(prefix)));ins={0:cmp,len(prefix):jump};fall=jump.address+jump.size
 paths=[]
 # A single source [BX] can be bounded by one comparison, avoiding unrelated
 # sum constraints. Both tested paths have satisfiable original predicates.
 for taken,nextpc in [(False,fall),(True,jump.operands[0].imm)]:
  result=path_proof(ins,dict(nodes=[(0,len(prefix)),(len(prefix),nextpc)],cut=0,reason='actual CMP/JA path'),bytes.fromhex('678d07'),bytes.fromhex('8d4300'),32);assert result['status']==('counterexample' if taken else 'proved_on_path');paths.append(result)
 (DEST/'regressions.json').write_text(json.dumps(dict(passed=True,minimal_conditions=rows,cases=cases,branch_paths=paths,installed=0,scope='Exact LEA32 condition, full-register/flag/memory-event comparisons, satisfiable predecessor-derived conditions and permanent counterexamples. These test prototypes are not NT4 site approvals.'),indent=2)+'\n');print('LEA32 weakest-condition and memory-extension regressions passed',len(cases),flush=True)
if __name__=='__main__':main()
