"""Independent host fixtures for the actual aggregate header, then ROM control."""
from v55_common import *
import subprocess

def host():
    dest=OUT/'aggregate-host-qualification-r2';dest.mkdir(parents=True,exist_ok=True)
    put(dest/'v55_aggregate.h',(ROOT/'v55_aggregate_r2.h').read_bytes())
    put(dest/'targets.txt',b'10000 4 1 66b81000\n20000 1 2 90\n801f2b90 1 3 9c\n')
    code=r'''
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <assert.h>
static uint32_t v49_block,cpl55;static unsigned cache55;static int cache_readable55=1;
static unsigned char region1[4]={0x66,0xb8,0x10,0},region2[1]={0x90};
static uint32_t p44_cpl(void){return cpl55;}
static int p34_byte(uint32_t pc,uint32_t dir,uint8_t*byte){
 (void)dir;if(pc==0x801f2b90U){*byte=0x9c;return 1;}if(pc==0x801f9c90U){*byte=cache55;return cache_readable55;}if(pc>=0x10000&&pc<0x10004){*byte=region1[pc-0x10000];return 1;}
 if(pc==0x20000){*byte=region2[0];return 1;}return 0;
}
#include "v55_aggregate.h"
int main(void){
 unsigned char before[4];memcpy(before,region1,4);v49_block=1;cpl55=3;
 for(unsigned n=0;n<100;n++){v55_begin(0x10000,0x30000);v55_dispatch_done(3+n%5,n%13==0);v55_commit();}
 assert(v55_nb==1);assert(v55_buckets[0].attempts==100&&v55_buckets[0].completed==92&&v55_buckets[0].faults==8);
 assert(v55_buckets[0].body==500&&v55_buckets[0].min==3&&v55_buckets[0].max==7);
 region1[0]^=1;v55_begin(0x10000,0x30000);v55_dispatch_done(999,0);v55_commit();region1[0]^=1;
 assert(v55_buckets[0].mismatch==1&&v55_buckets[0].attempts==100);
 v49_block=2;cpl55=0;
 for(unsigned n=0;n<17;n++){v55_begin(0x20000,0x30000);v55_dispatch_done(2,0);v55_commit();}
 v55_begin(0x20000,0x30000);v55_dispatch_done(-1,1);v55_commit();
 assert(v55_nb==2&&v55_buckets[1].attempts==18&&v55_buckets[1].completed==17&&v55_buckets[1].faults==1&&v55_buckets[1].body==34);
 assert(v55_negative_body==1);v55_nb=4096;v55_phase=v49_block=3;
 v55_begin(0x10000,0x30000);assert(v55_overflow==1&&v55_current==-1);v55_nb=2;
 for(int k=0;k<5;k++){cache55=k;cache_readable55=k!=4;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,0);v55_commit();}
 cache55=1;cache_readable55=1;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,1);v55_commit();
 assert(v55_nb==3);for(int k=0;k<5;k++){assert(v55_buckets[2].cache_attempts[k]==(k==1?2:1));assert(v55_buckets[2].cache_completed[k]==1);}

 assert(!memcmp(before,region1,4)&&region2[0]==0x90);v49_block=0;v55_begin(0x33333,0x30000);v55_flush();
 printf("{\"passed\":true,\"attested_attempts\":124,\"completion_no_abort\":114,\"faults\":10,\"body_debit\":552,\"mismatch_rejected\":true,\"negative_debit_preserved\":true,\"overflow_preserved\":true,\"guest_fixture_unchanged\":true}\n");
 return 0;
}
'''
    put(dest/'qualify.c',code.encode());compiler=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin/gcc.exe'
    env=dict(os.environ,PATH=str(compiler.parent)+';'+os.environ.get('PATH',''),
        NT4_V55_TARGETS=str(dest/'targets.txt'),NT4_V55_AGGREGATE=str(dest/'aggregate.json'))
    result=subprocess.run([str(compiler),'-std=c11','-O2','-Wall','-Wextra',str(dest/'qualify.c'),'-o',str(dest/'qualify.exe')],env=env,capture_output=True)
    put(dest/'compile.txt',result.stdout+result.stderr);assert result.returncode==0,result.stderr[-2000:]
    result=subprocess.run([str(dest/'qualify.exe')],env=env,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
    put(dest/'stdout.json',result.stdout);put(dest/'stderr.txt',result.stderr);assert result.returncode==0,(result.returncode,result.stderr)
    tested=json.loads(result.stdout);assert tested['passed']
    aggregate=read(dest/'aggregate.json');assert aggregate['overflow']==aggregate['negative_body']==1
    assert sum(r['attempts'] for r in aggregate['buckets'])==124
    assert sum(r['completed'] for r in aggregate['buckets'])==114
    assert sum(r['body_debit'] for r in aggregate['buckets'])==552
    emit('aggregate-host-qualification-r2.json',dict(passed=True,fixtures=tested,
        source_sha256=sha(dest/'qualify.c'),header_sha256=sha(dest/'v55_aggregate.h'),
        executable_sha256=sha(dest/'qualify.exe'),aggregate_sha256=sha(dest/'aggregate.json'),
        ROM_control_still_required=True,full_emulator_or_scheduler_not_certified=True))
    print('Actual aggregate header host fixtures passed; invalid/mismatch/overflow cases retained',flush=True)

def rom():
    from vm_preflight_v55 import require_idle
    require_idle('aggregate-ROM')
    assert not LOCK.exists(),'Do not start an emulator while the shared coordinator is held'
    assert read(OUT/'aggregate-host-qualification-r2.json')['passed']
    budget(5_000_000)
    package=ROOT/'performance-v50/observer-ROM-package-r1'
    put(OUT/'aggregate-ROM-r2-targets.txt',b'10000 4 1 66b81000\n')
    import calibrate_direct_cpu_v40 as runtime
    results=[]
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:
        for label,exe in [('control',ROOT/'performance-v50/observer-r1/86Box.exe'),('aggregate',OUT/'aggregate-observer-r2/86Box.exe')]:
            folder=OUT/('aggregate-ROM-r2-'+label);trace=OUT/('aggregate-ROM-r2-'+label+'-events.jsonl')
            env=dict(os.environ,NT4_V49_TRACE=str(trace),NT4_V49_TARGETS=str(package/'targets.txt'),
                NT4_V55_TARGETS=str(OUT/'aggregate-ROM-r2-targets.txt'),NT4_V55_AGGREGATE=str(OUT/('aggregate-ROM-r2-'+label+'-counts.json')),
                NT4_V55_FLUSH_HITS='1',NT4_V55_CACHE_PC='10000',NT4_V55_CACHE_VA='80060',PATH=str(runtime.p.APP)+';'+str(runtime.p.DEPS/'bin')+';'+os.environ.get('PATH',''),
                QT_QPA_PLATFORM_PLUGIN_PATH=str(runtime.p.APP/'plugins/platforms'))
            result=subprocess.run([sys.executable,str(package/'rf50_observer_run.py'),'--exe',str(exe),
                '--out',str(folder),'--timeout','60'],env=env,capture_output=True,timeout=80,
                creationflags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS)
            put(OUT/('aggregate-ROM-r2-'+label+'-console.txt'),result.stdout+result.stderr)
            assert result.returncode==0,(label,result.stderr[-1500:])
            record=read(folder/'result.json');assert record['marker']=='0x4800f00d'
            events=[json.loads(s) for s in trace.read_text().splitlines()];assert len(events)==1
            results.append(dict(label=label,exe_sha256=sha(exe),result_sha256=sha(folder/'result.json'),result=record,events=events))
    finally:LOCK.unlink()
    assert results[0]['result']['records']==results[1]['result']['records']
    count=read(OUT/'aggregate-ROM-r2-aggregate-counts.json');assert not count['overflow'] and not count['negative_body']
    assert len(count['buckets'])==1
    b=count['buckets'][0];assert b['attempts']==b['completed']==1 and b['faults']==b['byte_mismatch']==0
    assert b['cache_attempts']==b['cache_completed']==[1,0,0,0,0]
    assert b['body_debit']==results[1]['events'][0]['body']==results[0]['events'][0]['body']
    emit('aggregate-ROM-r2-qualification.json',dict(passed=True,results=results,aggregate=count,
        equal_17_architectural_records=True,body_counter_matches_parent_observer=True,
        qualified_exe_sha256=sha(OUT/'aggregate-observer-r2/86Box.exe'),
        whole_Windows_timing_PIT_scheduler_or_IRQ_attribution_not_certified=True))
    print('Aggregate ROM control passed: 17 records unchanged; counter/debit agree with parent',flush=True)

if __name__=='__main__':{'host':host,'rom':rom}[sys.argv[1]]()
