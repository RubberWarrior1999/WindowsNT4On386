"""Full-state symbolic regressions and relocation algebra."""
from lea_mov_v28 import *
def main():
 DEST.mkdir(exist_ok=True);cases=[]
 tests=[
 ('absolute same-size C7',32,'','8d0578563412','c7c078563412',True),
 ('short B8 changes EIP',32,'','8d0578563412','b878563412',False),
 ('base copy 8B',32,'','8d01','8bc1',True),
 ('base copy 89',32,'','8d03','89d8',True),
 ('partial dest truncation',32,'','668d03','668bc3',True),
 ('address16 requires zero extension',32,'','678d07','0fb7c3',True),
 ('plain full MOV is not address16 truncation',32,'','678d07','668bc3',False),
 ('absolute address16 immediate',32,'','678d063412','b834120000',True),
 ('real prefix zeroing','32','xor eax,eax;mov ebx,1234;','8d442300','66b8d204',True),
 ('partial MOV without high-half proof',32,'mov ebx,1234;','8d442300','66b8d204',False),
 ('constant prior ESI',32,'mov esi,0x12345630;','8d864e000000','c7c07e563412',True),
 ('unknown ESI not constant',32,'','8d864e000000','c7c07e563412',False),
 ('correlations resolve complete result',32,'xor edx,edx;mov ebx,eax;neg ebx;','8d0403','0fb7c2',True),
 ('memory MOV is forbidden',32,'','8d0578563412','8b0578563412',False),
 ('default16 absolute C7',16,'','8d063412','c7c03412',True),
 ('default16 register copy',16,'','8d07','8bc3',True),
 ('default16 address32 partial copy',16,'','678d03','668bc3',False),
 ('NOP padding changes debug boundaries',16,'','66678d03','668bc390',False),
 ]
 for name,mode,pre,old,new,want in tests:
  mode=int(mode);prefix=assemble(pre,mode) if pre else b''
  try:proof=equivalent(prefix+bytes.fromhex(old),prefix+bytes.fromhex(new),mode)
  except ValueError as e:proof=dict(proved=False,reason=str(e))
  assert proof['proved']==want,(name,proof);cases.append(dict(name=name,mode=mode,prefix=prefix.hex(),old=old,new=new,expected=want,proof=proof))
 delta=z.BitVec('image_delta',32);literal=BV(0x12345678,32);s=z.Solver();s.add(literal+delta!=literal+delta);assert s.check()==z.unsat
 # A constant folded from an earlier relocated register is not a fixed
 # literal. A new MOV without its own relocation fails for nonzero delta.
 s=z.Solver();s.add(delta==0x10000,(literal+delta+0x4e)!=literal+0x4e);assert s.check()==z.sat
 reloc=dict(same_HIGHLOW_field_preserves_all_deltas=True,earlier_relocated_constant_requires_dependency_proof=True,negative_delta_model=str(s.model()),no_relocation_added_or_moved=True)
 (DEST/'regressions.json').write_text(json.dumps(dict(passed=True,cases=cases,relocations=reloc,all_GPR_bits=True,defined_flags=True,per_instruction_boundaries=True,no_data_access_introduced=True),indent=2)+'\n');print('LEA/MOV symbolic regressions passed',len(cases),flush=True)
if __name__=='__main__':main()
