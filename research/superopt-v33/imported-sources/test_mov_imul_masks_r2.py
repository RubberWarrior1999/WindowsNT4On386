from common import *
import audit_mov_imul_masks_r2 as A
from test_chain_superopt_r1 import concrete_chain,BITS
import unittest,random
A.O=R/'mov-imul-mask-r2/regression-proofs';(A.O/'proofs').mkdir(parents=True,exist_ok=True)
class Tests(unittest.TestCase):
 def compare(self,old,new,bits=32):return A.proof(asm(old,bits),asm(new,bits),bits)
 def test_mov_imul_full_and_partial(self):
  for mode in [16,32]:
   for d,s in [('eax','ebx'),('ax','bx'),('esi','edx'),('si','dx')]:
    for k in [0,1,-1,2,7,-128,32767,-32768]:
     self.assertTrue(self.compare(f'mov {d},{s};imul {d},{d},{k}',f'imul {d},{s},{k}',mode)['accepted'])
 def test_intervening_independent_operations(self):
  self.assertTrue(self.compare('mov eax,ebx;lea esi,[esi+4];xor edx,edx;imul eax,eax,7','lea esi,[esi+4];xor edx,edx;imul eax,ebx,7')['accepted'])
 def test_clobbered_source_is_not_redundant(self):
  self.assertFalse(self.compare('mov eax,ebx;add ebx,1;imul eax,eax,7','add ebx,1;imul eax,ebx,7')['accepted'])
 def test_partial_move_does_not_define_full_source(self):
  self.assertFalse(self.compare('mov ax,bx;imul eax,eax,7','imul eax,ebx,7')['accepted'])
 def test_partial_mask_needs_flags_overwrite(self):
  self.assertFalse(self.compare('shr eax,2;shl eax,2','and al,0xfc')['accepted'])
  self.assertTrue(self.compare('shr eax,2;shl eax,2;cmp edi,eax','and al,0xfc;cmp edi,eax')['accepted'])
 def test_reverse_shifts_not_same_mask(self):
  self.assertFalse(self.compare('shl eax,2;shr eax,2;cmp edi,eax','and al,0xfc;cmp edi,eax')['accepted'])
  self.assertTrue(self.compare('shl eax,2;shr eax,2;cmp edi,eax','and eax,0x3fffffff;cmp edi,eax')['accepted'])
 def test_all_constant_shift_counts(self):
  for mode in [16,32]:
   for reg,width in [('eax',32),('ax',16)]:
    for n in range(1,width):
     for a,b,mask in [('shr','shl',((1<<width)-1)^((1<<n)-1)),('shl','shr',(1<<(width-n))-1)]:
      self.assertTrue(self.compare(f'{a} {reg},{n};{b} {reg},{n};cmp {reg},123',f'and {reg},{mask};cmp {reg},123',mode)['accepted'])
 def test_unequal_counts_rejected(self):
  self.assertFalse(self.compare('shr eax,2;shl eax,3;cmp eax,1','and eax,-4;cmp eax,1')['accepted'])
 def test_gdi_all_variants_symbolic_and_concrete(self):
  v=json.loads((R/'mov-imul-mask-r2/gdi-reachability.json').read_text())['variants'];old=bytes.fromhex(v.pop('original'));rng=random.Random(0x11679)
  for name,newhex in v.items():
   new=bytes.fromhex(newhex);self.assertTrue(A.proof(old,new,32)['accepted'])
   for k in range(128):
    vals={r:rng.getrandbits(32) for r in A.S.REGS};flags=0x8d7 if k%2 else 2
    x,xf,_=concrete_chain(old,32,vals,flags);y,yf,_=concrete_chain(new,32,vals,flags)
    self.assertEqual(x,y);self.assertEqual(xf&0x8d5,yf&0x8d5)
if __name__=='__main__':unittest.main()
