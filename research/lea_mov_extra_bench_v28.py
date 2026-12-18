"""Potential 66 removal by changing the MOV write width under proven state."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'lea-mov-v28/bench-extra';b.UNROLL=4
b.CASES=[
 ('partial-zero-upper-to-MOVZX','xor eax,eax;mov ebx,0xabcdef01;lea ax,[ebx]','xor eax,eax;mov ebx,0xabcdef01;movzx eax,bx',3000),
 ('partial-sign-high-to-MOVSX','mov eax,-1;mov ebx,0xabcdf001;lea ax,[ebx]','mov eax,-1;mov ebx,0xabcdf001;movsx eax,bx',3000),
]
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='LEAMOV28extra';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'LEAMOV28extra'];b.run(name)
