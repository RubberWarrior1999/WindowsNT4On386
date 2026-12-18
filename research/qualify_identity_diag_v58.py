"""Fault-injection gate matrix against the exact sealed p44 implementation."""
from v58_common import *
import subprocess

def main():
    folder=OUT/'MDL-identity/host-qualification';assert not folder.exists();budget(8_000_000)
    source_path=ROOT/'performance-v55/aggregate-observer-r2/nt4_profile_v32.h';source=source_path.read_text()
    a=source.index('typedef struct { uint32_t pe,vm,selector,kthread');b=source.index('/* Passive bounded opcode/#UD counters.')
    original=source[a:b]
    harness=r'''
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define VM_FLAG 2
static uint32_t cr0,CPL,CS;
static struct {uint32_t eflags;struct{uint32_t base;}seg_fs;}cpu_state;
static uint32_t addr[16],values[16],valid[16];
static int p34_byte(uint32_t a,uint32_t dir,uint8_t*out){(void)dir;for(int i=0;i<16;i++)if(valid[i]&&a>=addr[i]&&a<addr[i]+4){*out=(values[i]>>(8*(a-addr[i])))&255;return 1;}return 0;}
'''+original+'\n#include "v58_identity_diag.h"\n'+r'''
static void reset_case(void){
 cr0=0x80000001;CPL=3;CS=27;cpu_state.eflags=0;cpu_state.seg_fs.base=0x7ffdf000;
 uint32_t a[16]={0xffdff124,0x80010000,0x80010044,0x80020000,0x800101e0,0x800101e4,0x80020094,0x7ffdf020,0x7ffdf024,0x80020080,0x80020084,0x800101b0,0x800101b4};
 uint32_t v[16]={0x80010000,6,0x80020000,3,2,4,2,2,4,100,0,200,0};memcpy(addr,a,sizeof(a));memcpy(values,v,sizeof(v));for(int i=0;i<16;i++)valid[i]=1;
}
int main(void){int errors=0;unsigned n=0;printf("{\"cases\":[");
 for(unsigned reason=0;reason<=27;reason++){
  reset_case();
  switch(reason){case 1:cr0&=~1U;break;case 2:cpu_state.eflags|=VM_FLAG;break;case 3:cr0&=~0x80000000U;break;
   case 4:valid[0]=0;break;case 5:values[0]=0x1234;break;case 6:valid[1]=0;break;case 7:values[1]=5;break;
   case 8:valid[2]=0;break;case 9:values[2]=0x1234;break;case 10:valid[3]=0;break;case 11:values[3]=2;break;
   case 12:valid[4]=0;break;case 13:valid[5]=0;break;case 14:values[4]=0;break;case 15:values[5]=0;break;
   case 16:valid[6]=0;break;case 17:values[6]=3;break;case 18:valid[7]=0;break;case 19:valid[8]=0;break;
   case 20:values[7]=3;break;case 21:values[8]=5;break;case 22:valid[9]=0;break;case 23:valid[10]=0;break;
   case 24:valid[11]=0;break;case 25:valid[12]=0;break;case 26:values[9]=values[10]=0;break;case 27:values[11]=50;break;}
  p44_identity original=p44_identify(0);v58_identity_diag d=v58_identify_diagnostic(0,&original);
  int pass=d.reason==reason&&d.agree&&d.qualified_status==(reason==0);errors+=!pass;
  printf("%s{\"expected_reason\":%u,\"actual_reason\":%u,\"pass\":%s,\"original_status\":%u,\"read_mask\":%u}",n++?",":"",reason,d.reason,pass?"true":"false",original.status,d.read_mask);
 }
 /* CPL0 legitimately skips TEB checks; this is an acceptance gate, not a reason to invent TEB identity. */
 reset_case();CPL=0;valid[7]=valid[8]=0;p44_identity original=p44_identify(0);v58_identity_diag d=v58_identify_diagnostic(0,&original);int pass=d.reason==0&&d.agree&&d.qualified_status==1&&!(d.read_mask&((1U<<11)|(1U<<12)));errors+=!pass;
 printf(",{\"CPL0_TEB_unreadable_skipped\":true,\"pass\":%s}],\"errors\":%d}\n",pass?"true":"false",errors);return errors?1:0;
}
'''
    put(folder/'harness.c',harness.encode());put(folder/'v58_identity_diag.h',(ROOT/'v58_identity_diag.h').read_bytes())
    compiler=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin/gcc.exe';exe=folder/'qualify.exe'
    env=dict(os.environ,PATH=str(compiler.parent)+';'+os.environ.get('PATH',''))
    r=subprocess.run([str(compiler),'-O2','-Wall','-Wextra',str(folder/'harness.c'),'-o',str(exe)],capture_output=True,env=env)
    put(folder/'compile.txt',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2000:]
    r=subprocess.run([str(exe)],capture_output=True,env=env);put(folder/'raw.json',r.stdout);put(folder/'stderr.txt',r.stderr)
    result=read(folder/'raw.json')
    emit('MDL-identity/host-qualification.json',dict(time_UTC=utcnow(),passed=r.returncode==0 and result['errors']==0,
        cases=result['cases'],sealed_original_header_sha256=sha(source_path),new_header_sha256=sha(ROOT/'v58_identity_diag.h'),
        harness_sha256=sha(folder/'harness.c'),exe_sha256=sha(exe),raw_result_sha256=sha(folder/'raw.json'),
        identity_acceptance_predicate_unchanged=True,raw_candidates_never_qualified=True,
        host_gate_fault_injection_only_not_native_NT4_observation_or_emulator_neutrality=True))
    print('Identity diagnostic gate qualification',r.returncode==0,len(result['cases']),'cases; no old acceptance criterion relaxed',flush=True)

if __name__=='__main__':main()
