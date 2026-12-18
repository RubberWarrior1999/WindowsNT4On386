"""Independent compiled host fixtures for actual flag readers and debit core."""
from v50_common import *
import subprocess
import re


def main():
    lab=OUT/'observer-host-r1';lab.mkdir(parents=True,exist_ok=True)
    source=ROOT.parent/'86box-eisa-master-local/source/src/cpu/x86_flags.h'
    raw=source.read_text();prefix=raw[:raw.index('static __inline void\nflags_rebuild(void)')]
    put(lab/'flags_getters.h',prefix.encode())
    put(lab/'v50_debit.h',(ROOT/'v50_debit.h').read_bytes())
    code=r'''
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <assert.h>
#define C_FLAG 1
#define P_FLAG 4
#define A_FLAG 16
#define Z_FLAG 64
#define N_FLAG 128
#define V_FLAG 2048
struct {uint32_t flags,eflags,flags_op,flags_op1,flags_op2,flags_res;} cpu_state;
int tempc;static uint8_t znptable8[256];
#include "flags_getters.h"
#include "v50_debit.h"
static uint32_t flags_read(void){uint32_t value=(cpu_state.eflags<<16)|(cpu_state.flags&~0x8d5U);return value|(CF_SET()?1:0)|(PF_SET()?4:0)|(AF_SET()?16:0)|(ZF_SET()?64:0)|(NF_SET()?128:0)|(VF_SET()?2048:0);}
static uint32_t expected(uint32_t x,uint32_t y,int subtract,int preserve_cf,uint32_t old){
 uint32_t r=subtract?x-y:x+y;unsigned odd=0;for(unsigned i=0;i<8;i++)odd^=(r>>i)&1;
 uint64_t wide=(uint64_t)x+y;int64_t signedwide=subtract?(int64_t)(int32_t)x-(int32_t)y:(int64_t)(int32_t)x+(int32_t)y;
 uint32_t cf=preserve_cf?(old&1):(subtract?x<y:(wide>>32)!=0);
 uint32_t af=subtract?(x&15)<(y&15):((x&15)+(y&15)>15);
 return cf|(!odd?4:0)|(af?16:0)|(!r?64:0)|(r>>31?128:0)|((signedwide>2147483647LL||signedwide<(-2147483647LL-1))?2048:0);
}
int main(void){
 for(unsigned x=0;x<256;x++){unsigned p=0;for(unsigned b=0;b<8;b++)p^=(x>>b)&1;znptable8[x]=(!p?4:0)|(!x?64:0)|(x&128);}
 uint32_t seed=0x13579bdf;unsigned cases=0;
 for(unsigned n=0;n<10000;n++)for(unsigned op=0;op<4;op++){
  seed=seed*1664525U+1013904223U;uint32_t x=seed;seed=seed*1664525U+1013904223U;uint32_t y=op>=2?1:seed;
  cpu_state.flags=0x202|(n&1);cpu_state.eflags=n&1;cpu_state.flags_op=(uint32_t[]){FLAGS_ADD32,FLAGS_SUB32,FLAGS_INC32,FLAGS_DEC32}[op];cpu_state.flags_op1=x;cpu_state.flags_op2=y;cpu_state.flags_res=(op==1||op==3)?x-y:x+y;
  unsigned char snapshot[sizeof(cpu_state)];memcpy(snapshot,&cpu_state,sizeof(cpu_state));int oldtemp=tempc;
  uint32_t got=flags_read(),want=expected(x,y,op==1||op==3,op>=2,cpu_state.flags);
  assert((got&0x8d5)==want);assert((got>>16)==cpu_state.eflags);assert(!memcmp(snapshot,&cpu_state,sizeof(cpu_state)));assert(tempc==oldtemp);cases++;
 }
 v50_partition a=v50_partition_debit(100,97,90,85,500,515,1);assert(a.valid&&a.total==15&&a.fetch==3&&a.body==7&&a.epilogue==5&&a.unknown==0);
 a=v50_partition_debit(100,97,90,85,500,516,1);assert(!a.valid&&a.unknown==16);
 a=v50_partition_debit(100,97,90,85,500,515,0);assert(!a.valid&&a.unknown==15);
 a=v50_partition_debit(100,101,90,85,500,515,1);assert(!a.valid&&a.unknown==15);
 printf("{\"passed\":true,\"flag_cases\":%u,\"state_unchanged\":true,\"debit_3_7_5\":true,\"fetch_fault_or_mismatch_remains_unknown\":true}\n",cases);return 0;
}
'''
    put(lab/'qualify.c',code.encode())
    compiler=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin/gcc.exe'
    env=dict(os.environ,PATH=str(compiler.parent)+';'+os.environ.get('PATH',''))
    exe=lab/'qualify.exe'
    result=subprocess.run([str(compiler),'-std=c11','-O2','-Wall','-Wextra',str(lab/'qualify.c'),'-o',str(exe)],env=env,capture_output=True)
    put(lab/'compile.txt',result.stdout+result.stderr)
    assert result.returncode==0,result.stderr.decode(errors='replace')[-3000:]
    result=subprocess.run([str(exe)],env=env,capture_output=True,creationflags=subprocess.CREATE_NO_WINDOW)
    put(lab/'stdout.json',result.stdout);put(lab/'stderr.txt',result.stderr)
    assert result.returncode==0,(result.returncode,result.stderr)
    tested=json.loads(result.stdout)
    assert tested['passed'] and tested['flag_cases']==40000
    # Preserve the crucial scheduler counterexample as a separate dimension:
    # a thread may be marked Waiting before its executing continuation stops.
    logical_fixture=dict(logical_state='Waiting',effective_context='thread-A',model_cycles=7,
                         thread_state_implies_off_CPU=False,scope='synthetic admission regression, not an NT4 measurement')
    emit('observer-host-qualification.json',dict(passed=True,fixtures=tested,
         test_source_sha256=sha(lab/'qualify.c'),test_executable_sha256=sha(exe),
         debit_header_sha256=sha(lab/'v50_debit.h'),flags_source_sha256=sha(source),
         getter_prefix_sha256=sha(lab/'flags_getters.h'),Waiting_execution_counterexample=logical_fixture,
         actual_interpreter_replay_pending=True,Windows_scheduler_and_IRQ_DPC_exclusive_qualified=False,
         scope='compiled host fixtures for passive six-flag readers and postcommit debit partition only'))
    print('Observer host qualification PASS:',tested,flush=True)


if __name__=='__main__':main()
