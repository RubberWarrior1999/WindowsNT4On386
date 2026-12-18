"""Create an independent model revision; never edit the v31 reference."""
from pathlib import Path
import hashlib,json
ROOT=Path(__file__).resolve().parent
def main():
 out=ROOT/'superopt-v32';out.mkdir(exist_ok=True)
 names=['superopt_v31.py','superopt_model_v31.py','audit_superopt_v31.py','superopt_bench_v31.py','superopt_real_bench_v31.py']
 records=[dict(file=n,sha256=hashlib.sha256((ROOT/n).read_bytes()).hexdigest()) for n in names]
 (out/'v31-reference-hashes.json').write_text(json.dumps(records,indent=2)+'\n')
 target=ROOT/'superopt_model_v32.py';assert not target.exists()
 s=(ROOT/'superopt_model_v31.py').read_text();s=s.replace("'add','sub','inc','dec','neg','shl'","'add','sub','adc','sbb','inc','dec','neg','shl'")
 needle="            elif op in ['add','sub','cmp','inc','dec','neg']:"
 branch='''            elif op in ['adc','sbb']:
                if 'CF' in undefined:raise ValueError('ADC/SBB consumes undefined CF; independent nondeterministic proof required')
                carry=z.If(flags['CF'],BV(1,width+1),BV(0,width+1));wx=z.ZeroExt(1,x);wy=z.ZeroExt(1,y)
                wide=wx+wy+carry if op=='adc' else wx-wy-carry;value=z.Extract(width-1,0,wide);write(0,value);szp(value)
                put('CF',z.Extract(width,width,wide)==1 if op=='adc' else z.ULT(wx,wy+carry))
                put('AF',z.Extract(4,4,x^y^value)==1)
                sx=z.Extract(width-1,width-1,x);sy=z.Extract(width-1,width-1,y);sv=z.Extract(width-1,width-1,value)
                put('OF',z.And(sx==sy,sv!=sx) if op=='adc' else z.And(sx!=sy,sv!=sx))
'''
 assert needle in s;s=s.replace(needle,branch+needle);target.write_text(s)
 print('Independent v32 ADC/SBB model created; v31 preserved',flush=True)
if __name__=='__main__':main()
