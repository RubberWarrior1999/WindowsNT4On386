"""Add bounded read-only cache-state counters; preserve previous observer and evidence."""
from v55_common import *

def replace_once(text,old,new):
    assert text.count(old)==1,(old,text.count(old));return text.replace(old,new)

def main():
    header=(ROOT/'v55_aggregate.h').read_text()
    header=replace_once(header,'uint32_t min,max;} v55_bucket;',
        'uint32_t min,max;uint64_t cache_attempts[5],cache_completed[5];} v55_bucket;')
    header=replace_once(header,'static uint32_t v55_phase;',
        'static uint32_t v55_cache_pc=0x801f2b90U,v55_cache_va=0x801f9c90U;static int v55_cache_state=-1;\nstatic uint32_t v55_phase;')
    header=replace_once(header,'b->body,b->min,b->max);',
        'b->body,b->min,b->max);\n  fprintf(f,",\\\"cache_attempts\\\":[");for(int k=0;k<5;k++)fprintf(f,"%s%"PRIu64,k?",":"",b->cache_attempts[k]);fprintf(f,"],\\\"cache_completed\\\":[");for(int k=0;k<5;k++)fprintf(f,"%s%"PRIu64,k?",":"",b->cache_completed[k]);fprintf(f,"]}");')
    # The previous bucket writer closes the object; keep it open for new fields.
    header=replace_once(header,'\\\"debit_max\\\":%u}",','\\\"debit_max\\\":%u",')
    header=replace_once(header,'strcpy(v55_output,out);',
        'const char*cp=getenv("NT4_V55_CACHE_PC"),*cv=getenv("NT4_V55_CACHE_VA");if(cp)v55_cache_pc=strtoul(cp,0,16);if(cv)v55_cache_va=strtoul(cv,0,16);\n strcpy(v55_output,out);')
    header=replace_once(header,'v55_current=-1;if(!v55_on)return;',
        'v55_current=-1;v55_cache_state=-1;if(!v55_on)return;')
    header=replace_once(header,'b->attempts++;v55_current=bucket;',
        'b->attempts++;if(pc==v55_cache_pc){uint8_t value;if(!p34_byte(v55_cache_va,dir,&value))v55_cache_state=4;else v55_cache_state=value<3?value:3;b->cache_attempts[v55_cache_state]++;}v55_current=bucket;')
    header=replace_once(header,'if(v55_fault)b->faults++;else b->completed++;',
        'if(v55_fault)b->faults++;else{b->completed++;if(v55_cache_state>=0)b->cache_completed[v55_cache_state]++;}')
    put(ROOT/'v55_aggregate_r2.h',header.encode())
    builder=(ROOT/'build_aggregate_v55.py').read_text()
    builder=builder.replace("dest=OUT/'aggregate-observer-r1'","dest=OUT/'aggregate-observer-r2'")
    builder=builder.replace("(ROOT/'v55_aggregate.h')","(ROOT/'v55_aggregate_r2.h')")
    builder=builder.replace("'aggregate-observer-build.json'","'aggregate-observer-build-r2.json'")
    put(ROOT/'build_predicate_observer_v55.py',builder.encode())
    qualifier=(ROOT/'qualify_aggregate_v55_r2.py').read_text()
    qualifier=qualifier.replace("'aggregate-host-qualification'","'aggregate-host-qualification-r2'")
    qualifier=qualifier.replace("(ROOT/'v55_aggregate.h')","(ROOT/'v55_aggregate_r2.h')")
    qualifier=qualifier.replace("'aggregate-host-qualification.json'","'aggregate-host-qualification-r2.json'")
    qualifier=qualifier.replace('aggregate-observer-r1','aggregate-observer-r2').replace('aggregate-ROM-','aggregate-ROM-r2-')
    qualifier=replace_once(qualifier,"b'10000 4 1 66b81000\\n20000 1 2 90\\n'","b'10000 4 1 66b81000\\n20000 1 2 90\\n801f2b90 1 3 9c\\n'")
    qualifier=replace_once(qualifier,'static uint32_t v49_block,cpl55;',
        'static uint32_t v49_block,cpl55;static unsigned cache55;static int cache_readable55=1;')
    qualifier=replace_once(qualifier,' (void)dir;if(pc>=0x10000',
        ' (void)dir;if(pc==0x801f2b90U){*byte=0x9c;return 1;}if(pc==0x801f9c90U){*byte=cache55;return cache_readable55;}if(pc>=0x10000')
    qualifier=replace_once(qualifier,'assert(v55_overflow==1&&v55_current==-1);v55_nb=2;',
        '''assert(v55_overflow==1&&v55_current==-1);v55_nb=2;
 for(int k=0;k<5;k++){cache55=k;cache_readable55=k!=4;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,0);v55_commit();}
 cache55=1;cache_readable55=1;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,1);v55_commit();
 assert(v55_nb==3);for(int k=0;k<5;k++){assert(v55_buckets[2].cache_attempts[k]==(k==1?2:1));assert(v55_buckets[2].cache_completed[k]==1);}
''')
    for a,b in[('attested_attempts\\\":118','attested_attempts\\\":124'),('completion_no_abort\\\":109','completion_no_abort\\\":114'),('faults\\\":9','faults\\\":10'),('body_debit\\\":534','body_debit\\\":552')]:
        qualifier=replace_once(qualifier,a,b)
    for a,b in[("==118","==124"),("==109","==114"),("==534","==552")]:qualifier=replace_once(qualifier,a,b)
    qualifier=replace_once(qualifier,"NT4_V55_FLUSH_HITS='1',PATH=", "NT4_V55_FLUSH_HITS='1',NT4_V55_CACHE_PC='10000',NT4_V55_CACHE_VA='80060',PATH=")
    qualifier=replace_once(qualifier,"assert b['body_debit']==results", "assert b['cache_attempts']==b['cache_completed']==[1,0,0,0,0]\n    assert b['body_debit']==results")
    put(ROOT/'qualify_predicate_observer_v55.py',qualifier.encode())
    runner=(ROOT/'run_guest_v55_r2.py').read_text().replace('aggregate-observer-r1','aggregate-observer-r2')
    runner=runner.replace('aggregate-ROM-qualification.json','aggregate-ROM-r2-qualification.json').replace('aggregate-host-qualification.json','aggregate-host-qualification-r2.json')
    put(ROOT/'run_guest_v55_r3.py',runner.encode())
    emit('predicate-observer-predeclared.json',dict(header_sha256=sha(ROOT/'v55_aggregate_r2.h'),
        cache_entry_PC=0x801f2b90,cache_VA=0x801f9c90,
        cache_classes=['0 cold','1 positive','2 rejected','other','unreadable'],
        only_cache1_is_candidate_eligible_condition=True,no_guest_or_cycle_writes=True,
        new_observer_requires_host_and_actual_ROM_qualification=True,
        new_obligation='Actual positive-cache fraction and native Compare64 low/high/success outcome frequency; do not infer savings from total entry count',
        previous_artifacts_or_binarios_unchanged=True,no_accepted_OS_phases_repeated=True,
        scope='Entry byte-attested snapshots and no-abort completion, not function return, global residence proof or candidate admission'))
    print('Predicate observer sources prepared; five cache classes, no guest/cycle writes; independent qualifications pending',flush=True)

if __name__=='__main__':main()
