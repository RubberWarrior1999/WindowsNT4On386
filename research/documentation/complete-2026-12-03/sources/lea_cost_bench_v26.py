"""Exact LEA16 truncating encodings; no zero-upper timing precondition."""
import boolean_bench_v24 as b
from address_prefix_v26 import variants,instructions
b.BENCH=b.ROOT/'prefix-v26/lea-modular/bench'
b.UNROLL=4
b.PROGRAM_TRANSFORM=lambda code:code.replace('call clock;mov ebp,eax;','call clock;mov edx,eax;').replace('mov edx,eax;mov eax,ebp;sub eax,edx;','sub edx,eax;mov eax,edx;')
raws=['66678d00','66678d01','66678d02','66678d03','66678d07','66678d4600','66678d04','66678d05','66678d40ff','66678d41a1','66678d4280','66678d437f','66678d47ff','678d3e9067']
b.CASES=[]
for n,raw in enumerate(raws):
 old=bytes.fromhex(raw);opts=variants(old,32)
 assert opts,(raw,opts)
 new=bytes.fromhex(opts[0]['bytes']);as_bytes=lambda x:'.byte '+','.join(str(v) for v in x)+';'
 seed='mov ebx,0xabcdffff;mov edi,0x89abfff0;mov ebp,0x8765fffe;'
 b.CASES.append((f'LEA16-form-{n}-'+instructions(old)[0].op_str,seed+as_bytes(old),seed+as_bytes(new),2000))
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='LEA26-r3';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'LEA26-r3'];b.run(name)
