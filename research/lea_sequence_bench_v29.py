"""Complete sequences: final-only fusion versus strict equal-boundary encoding."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'lea-sequence-v29/bench';b.UNROLL=4
b.CASES=[
 ('strict-SIB-sequence','mov ebx,0x12345670;.byte 141,67,0;lea eax,[eax+2];test eax,eax;','mov ebx,0x12345670;.byte 141,4,35;lea eax,[eax+2];test eax,eax;',2000),
 ('fusion-LEA-LEA-final-only','lea eax,[eax+1];lea eax,[eax+2];','lea eax,[eax+3];',2000),
 ('fusion-SHL-LEA-TEST-final-only','shl eax,1;lea eax,[eax+4];test eax,eax;','lea eax,[eax+eax+4];test eax,eax;',2000),
 ('fusion-IMUL-LEA-TEST-final-only','imul eax,eax,3;lea eax,[eax+10];test eax,eax;','lea eax,[eax+eax*2+10];test eax,eax;',2000),
 ('fusion-dead-LEA-MOV-final-only','lea eax,[ebx+7];mov eax,edx;','mov eax,edx;',2000),
 ('fusion-constant-final-only','xor eax,eax;lea eax,[eax+7];test eax,eax;','mov eax,7;test eax,eax;',2000),
]
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='LEASEQ29';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'LEASEQ29'];b.run(name)
