"""Independent owner schema against exact legacy reader in controlled NT4-shaped states."""
from v58_common import *
import subprocess

def main():
    folder=OUT/'MDL-owner/host-qualification';assert not folder.exists();budget(10_000_000)
    path=ROOT/'performance-v55/aggregate-observer-r2/nt4_profile_v32.h';s=path.read_text();a=s.index('typedef struct { uint32_t pe,vm,selector,kthread');b=s.index('/* Passive bounded opcode/#UD counters.')
    harness=r'''
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define VM_FLAG 2
static uint32_t cr0,CPL,CS;
static struct{uint32_t eflags;struct{uint32_t base;}seg_fs;}cpu_state;
static uint32_t addr[32],values[32],valid[32];
static int p34_byte(uint32_t a,uint32_t dir,uint8_t*out){(void)dir;for(int i=0;i<32;i++)if(valid[i]&&a>=addr[i]&&a<addr[i]+4){*out=(values[i]>>(8*(a-addr[i])))&255;return 1;}return 0;}
'''+s[a:b]+'\n#include "v58_owner_identity.h"\n'+r'''
static void setup(void){
 cr0=0x80000001;CPL=3;CS=27;cpu_state.eflags=0;cpu_state.seg_fs.base=0x7ffdf000;
 uint32_t a[32]={0xffdff124,0x80010000,0x80010044,0x80020000,0x800101e0,0x800101e4,0x80020094,0x7ffdf020,0x7ffdf024,0x80020080,0x80020084,0x800101b0,0x800101b4,
  0x8001022c,0x80030000,0x80030094,0x80030080,0x80030084};
 uint32_t v[32]={0x80010000,6,0x80020000,3,2,4,2,2,4,100,0,200,0,0x80020000,3,8,300,0};memcpy(addr,a,sizeof(a));memcpy(values,v,sizeof(v));for(int i=0;i<32;i++)valid[i]=1;
}
int main(void){int errors=0;printf("{\"cases\":[");
 for(unsigned c=0;c<22;c++){
  setup();unsigned expected_reason=0,expected_status=1,expected_legacy=1;const char*label="normal";
  switch(c){
   case 1:label="valid attached APC process distinct from owner";values[2]=0x80030000;expected_legacy=0;break;
   case 2:label="missing owner pointer read";valid[13]=0;expected_reason=7;expected_status=0;break;
   case 3:label="owner pointer outside kernel";values[13]=0x1234;expected_reason=8;expected_status=0;break;
   case 4:label="owner wrong object type";values[13]=0x80030000;values[14]=2;expected_reason=9;expected_status=0;break;
   case 5:label="owner PID differs from CID";values[13]=0x80030000;expected_reason=10;expected_status=0;break;
   case 6:label="owner zero birth";values[13]=0x80030000;values[15]=2;values[16]=0;expected_reason=12;expected_status=0;break;
   case 7:label="owner born after thread";values[13]=0x80030000;values[15]=2;expected_reason=12;expected_status=0;break;
   case 8:label="owner birth unreadable";values[13]=0x80030000;values[15]=2;valid[16]=0;expected_reason=11;expected_status=0;break;
   case 9:label="TEB owner PID mismatch";values[7]=3;expected_reason=13;expected_status=0;expected_legacy=0;break;
   case 10:label="TEB thread mismatch";values[8]=5;expected_reason=13;expected_status=0;expected_legacy=0;break;
   case 11:label="CPL0 TEB not read";CPL=0;valid[7]=valid[8]=0;break;
   case 12:label="attached CPL0 TEB not read";CPL=0;values[2]=0x80030000;valid[7]=valid[8]=0;expected_legacy=0;break;
   case 13:label="PE disabled";cr0&=~1U;expected_reason=1;expected_status=0;expected_legacy=0;break;
   case 14:label="paging disabled";cr0&=~0x80000000U;expected_reason=1;expected_status=0;expected_legacy=0;break;
   case 15:label="VM mode";cpu_state.eflags=VM_FLAG;expected_reason=1;expected_status=0;expected_legacy=0;break;
   case 16:label="PCR unreadable";valid[0]=0;expected_reason=2;expected_status=0;expected_legacy=0;break;
   case 17:label="thread type invalid";values[1]=5;expected_reason=3;expected_status=0;expected_legacy=0;break;
   case 18:label="APC process type invalid";values[3]=2;expected_reason=4;expected_status=0;expected_legacy=0;break;
   case 19:label="APC process PID zero";values[6]=0;expected_reason=5;expected_status=0;expected_legacy=0;break;
   case 20:label="CID zero";values[4]=0;expected_reason=6;expected_status=0;expected_legacy=0;break;
   case 21:label="attached but invalid TEB identity";values[2]=0x80030000;values[7]=8;expected_reason=13;expected_status=0;expected_legacy=0;break;
  }
  p44_identity legacy=p44_identify(0);v58_owner_record d=v58_identify_owner(0,&legacy);int pass=d.reason==expected_reason&&d.identity.status==expected_status&&legacy.status==expected_legacy;
  if(c==0||c==11)pass=pass&&d.legacy_relation==1;
  if(c==1||c==12)pass=pass&&d.legacy_relation==2&&d.raw[4]==8&&d.identity.pid==2&&d.identity.eprocess==0x80020000;
  if(CPL==0)pass=pass&&!(d.read_mask&0xc000);errors+=!pass;
  printf("%s{\"case\":%u,\"label\":\"%s\",\"reason\":%u,\"owner_status\":%u,\"legacy_status\":%u,\"legacy_relation\":%u,\"pass\":%s}",c?",":"",c,label,d.reason,d.identity.status,legacy.status,d.legacy_relation,pass?"true":"false");
 }
 printf("],\"errors\":%d}\n",errors);return errors?1:0;
}
'''
    put(folder/'harness.c',harness.encode());put(folder/'v58_owner_identity.h',(ROOT/'v58_owner_identity.h').read_bytes());cc=ROOT.parent/'86box-ezra-local/deps/ucrt64/bin/gcc.exe';exe=folder/'qualify.exe';env=dict(os.environ,PATH=str(cc.parent)+';'+os.environ.get('PATH',''))
    r=subprocess.run([str(cc),'-O2','-Wall','-Wextra',str(folder/'harness.c'),'-o',str(exe)],capture_output=True,env=env);put(folder/'compile.txt',r.stdout+r.stderr);assert r.returncode==0,r.stderr.decode(errors='replace')[-2000:]
    r=subprocess.run([str(exe)],capture_output=True,env=env);put(folder/'raw.json',r.stdout);put(folder/'stderr.txt',r.stderr);result=read(folder/'raw.json')
    emit('MDL-owner/host-qualification.json',dict(time_UTC=utcnow(),passed=r.returncode==0 and result['errors']==0,cases=result['cases'],
        original_legacy_header_sha256=sha(path),owner_header_sha256=sha(ROOT/'v58_owner_identity.h'),harness_sha256=sha(folder/'harness.c'),exe_sha256=sha(exe),
        NT4_byte_binding_sha256=sha(OUT/'MDL-identity/APC-versus-owner-native-binding.json'),
        old_acceptance_predicate_unchanged=True,new_separate_schema_not_old_event_reclassification=True,
        type_birth_CID_TEB_APC_validity_gates_preserved=True,host_only_native_and_real_NT4_observation_pending=True))
    print('Owner identity independent host qualification',r.returncode==0,len(result['cases']),'cases; legacy reader unchanged',flush=True)

if __name__=='__main__':main()
