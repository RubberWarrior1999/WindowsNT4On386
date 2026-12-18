"""Measure same-boundary realization of the 89 partial-mask candidates."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'boolean-v25/bench-boundaries'
b.CASES=[('partial-mask-preserved-boundaries','.byte 51,219,102,139,218,131,227,15;','.byte 51,219,15,183,218,131,227,15;',5000)]
if __name__=='__main__':
    if len(b.sys.argv)==1:b.build()
    elif b.sys.argv[1]=='summarize':
        import summarize_boolean_bench_v24 as s
        s.BENCH=b.BENCH;s.RUN_SUFFIX='boundary25';s.main()
    else:
        name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'boundary25'];b.run(name)
