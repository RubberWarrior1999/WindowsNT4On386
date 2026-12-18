"""Controlled expansion fixtures; all positive alternatives stay distinct."""
from superopt_v32 import *
def main():
 examples=[
  ('MOVZX-after-SHR','shr eax,16;movzx eax,ax'),
  ('MOVSX-sign-correlation','sar eax,16;movsx eax,ax'),
  ('MOVSX-positive-known-mask','and eax,127;movsx eax,al'),
  ('MOVSX-idempotence','movsx eax,ax;movsx eax,ax'),
  ('shift-mask-chain','shr eax,8;shr eax,8;and eax,65535;test eax,eax'),
  ('mask-chain','and eax,255;and eax,127;and eax,63;test eax,eax'),
  ('ADC-zero-low-word','add eax,0;adc edx,0'),
  ('SBB-zero-low-word','sub eax,0;sbb edx,0'),
  ('ADC-64-live','mov ebp,0;add eax,ebx;adc edx,ecx;mov ebp,0'),
  ('SBB-64-live','mov ebp,0;sub eax,ebx;sbb edx,ecx;mov ebp,0'),
  ('constant27-Pareto','imul eax,eax,27;lea eax,[eax+1];test eax,eax'),
  ('constant100-factors','imul eax,eax,100;test eax,eax'),
  ('constant-negative7-signed-digits','mov ebx,eax;imul eax,eax,-7;test eax,eax'),
 ]
 rows=[]
 for name,asm in examples:
  r=synthesize(assemble(asm,32));r['name']=name;r['controlled_test_only']=True;rows.append(r);print('v32 fixture',name,len(r['alternatives']),flush=True)
 (DEST/'fixtures.json').write_text(json.dumps(rows,indent=2)+'\n')
if __name__=='__main__':main()
