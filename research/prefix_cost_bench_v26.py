"""Exact-encoding operand/address-prefix PIT catalog, four private profiles."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'prefix-v26/bench-costs'
b.CASES=[
 ('66-word-register','xor ebx,ebx;.byte 102,139,218;','xor ebx,ebx;.byte 15,183,218;',3000),
 ('66-word-memory','xor eax,eax;.byte 102,139,6;','xor eax,eax;.byte 15,183,6;',3000),
 ('66-inc-bounded','and eax,1023;.byte 102,64;','and eax,1023;.byte 255,192;',3000),
 ('66-dec-positive','and eax,1023;or eax,1;.byte 102,72;','and eax,1023;or eax,1;.byte 255,200;',3000),
 ('66-test-range','and eax,127;.byte 102,133,192;','and eax,127;.byte 131,200,0;',3000),
 ('66-xor-zero-upper','and eax,65535;.byte 102,49,192;','and eax,65535;.byte 131,224,0;',3000),
 ('66-mov-byte-imm','.byte 102,176,123;','.byte 198,192,123;',3000),
 ('66-inc-byte-memory','.byte 102,254,6;','.byte 254,70,0;',1000),
 ('67-ignored-inc','.byte 103,64;','.byte 255,192;',3000),
 ('67-bx-di-to-sib','mov ebx,0x2000;mov edi,0x3000;.byte 103,139,1;','mov ebx,0x2000;mov edi,0x3000;.byte 139,4,59;',3000),
 ('67-lea-bx-di','mov ebx,0x2000;mov edi,0x3000;.byte 103,141,1;','mov ebx,0x2000;mov edi,0x3000;.byte 141,4,59;',3000),
 ('67-absolute-disp16','.byte 103,139,6,64,80;','.byte 161,64,80,0,0;',3000),
]
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='prefix26';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'prefix26'];b.run(name)
