"""Measure the exact eight-byte pattern found in 89 rooted code windows."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'boolean-v24/bench-partial-mask'
b.CASES=[('zero-partial-copy-mask-exact','.byte 51,219,102,139,218,131,227,15;','.byte 137,211,129,227,15,0,0,0;',5000)]
if __name__=='__main__':
    if len(b.sys.argv)==1:b.build()
    elif b.sys.argv[1]=='summarize':
        import summarize_boolean_bench_v24 as s
        s.BENCH=b.BENCH;s.RUN_SUFFIX='partial1';s.main()
    else:
        name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'partial1'];b.run(name)
