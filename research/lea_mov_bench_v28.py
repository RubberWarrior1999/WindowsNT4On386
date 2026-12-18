"""Per-encoding PIT comparisons; shorter controls never imply admission."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'lea-mov-v28/bench';b.UNROLL=4
b.CASES=[
 ('absolute6-LEA-to-C7','.byte 141,5,120,86,52,18;','.byte 199,192,120,86,52,18;',3000),
 ('absolute-short5-control','.byte 141,5,120,86,52,18;','.byte 184,120,86,52,18;',3000),
 ('base-copy-8B','lea eax,[ecx]','mov eax,ecx',3000),
 ('base-copy-89','mov ebx,0xabcdef01;lea eax,[ebx]','mov ebx,0xabcdef01;.byte 137,216;',3000),
 ('partial16-copy','mov ebx,0xabcdef01;lea ax,[ebx]','mov ebx,0xabcdef01;mov ax,bx',3000),
 ('address16-zero-extend','mov ebx,0xabcdef01;.byte 103,141,7;','mov ebx,0xabcdef01;movzx eax,bx',3000),
 ('constant-ESI-plus-4E','mov esi,0x12345630;.byte 141,134,78,0,0,0;','mov esi,0x12345630;.byte 199,192,126,86,52,18;',3000),
 ('correlation-cancel','xor edx,edx;mov ebx,eax;neg ebx;lea eax,[eax+ebx]','xor edx,edx;mov ebx,eax;neg ebx;movzx eax,dx',2000),
 ('zero-SIB-to-word-immediate','mov ebx,1234;xor eax,eax;.byte 141,68,35,0;','mov ebx,1234;xor eax,eax;mov ax,1234',2000),
 ('zero-disp-short-control','mov ebx,0xabcdef01;lea eax,[ebx+0]','mov ebx,0xabcdef01;mov eax,ebx',3000),
 ('MOV-C7-versus-B8-control','.byte 199,192,120,86,52,18;','.byte 184,120,86,52,18;',3000),
]
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='LEAMOV28';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'LEAMOV28'];b.run(name)
