"""Direct strict-v25 versus max fusion comparison, four independent CPUs."""
import boolean_bench_v24 as b
b.BENCH=b.ROOT/'maxperf-v30/bench';b.UNROLL=16
b.CASES=[('strict-v25-to-max-register-mask','.byte 51,219,15,183,218,131,227,15;','.byte 137,211,129,227,15,0,0,0;',5000)]
if __name__=='__main__':
 if len(b.sys.argv)==1:b.build()
 elif b.sys.argv[1]=='summarize':
  import summarize_boolean_bench_v24 as s
  s.BENCH=b.BENCH;s.RUN_SUFFIX='MAXPERF30';s.main()
 else:
  name=b.sys.argv[1];b.sys.argv=[b.sys.argv[0],name,'MAXPERF30'];b.run(name)
