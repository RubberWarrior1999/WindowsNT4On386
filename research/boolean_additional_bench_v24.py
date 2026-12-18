"""Separate ROM cohort for factoring and exact-size Boolean encodings."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'boolean-v24/bench-additional'
b.CASES=[
 ('factor-restored-scratch','mov edx,eax;and edx,ebx;and eax,ecx;or eax,edx;mov edx,ebx','mov edx,ebx;or edx,ecx;and eax,edx;mov edx,ebx',5000),
 ('double-not-to-exact-lea','not eax;not eax','.byte 141,68,32,0;',5000),
 ('two-and-to-full-immediate','and eax,127;and eax,63','.byte 129,224,63,0,0,0;',5000),
 ('two-nop-to-sib-disp0','.byte 240,1,6,144,144;','.byte 240,1,68,38,0;',1000),
]
if __name__=='__main__':
    if len(b.sys.argv)==1:b.build()
    elif b.sys.argv[1]=='summarize':
        import summarize_boolean_bench_v24 as s
        s.BENCH=b.BENCH;s.RUN_SUFFIX='additional1';s.main()
    else:
        name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'additional1'];b.run(name)
