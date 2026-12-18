
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define VM_FLAG 2
static uint32_t cr0,CPL,CS;
static struct{uint32_t eflags;struct{uint32_t base;}seg_fs;}cpu_state;
static uint32_t addr[32],values[32],valid[32];
static int p34_byte(uint32_t a,uint32_t dir,uint8_t*out){(void)dir;for(int i=0;i<32;i++)if(valid[i]&&a>=addr[i]&&a<addr[i]+4){*out=(values[i]>>(8*(a-addr[i])))&255;return 1;}return 0;}
typedef struct { uint32_t pe,vm,selector,kthread,eprocess,pid,tid,pbirthlo,pbirthhi,tbirthlo,tbirthhi,status; } p44_identity;
static p44_identity p44_last_identity;
static int p44_u32(uint32_t address,uint32_t dir,uint32_t*value){uint8_t*b=(uint8_t*)value;for(int i=0;i<4;i++)if(!p34_byte(address+i,dir,b+i))return 0;return 1;}
static uint32_t p44_cpl(void){return !(cr0&1)?0:(cpu_state.eflags&VM_FLAG)?3:CPL;}
static p44_identity p44_identify(uint32_t dir){
 p44_identity x;memset(&x,0,sizeof(x));x.pe=!!(cr0&1);x.vm=x.pe&&!!(cpu_state.eflags&VM_FLAG);x.selector=CS;
 if(!x.pe||x.vm||!(cr0&0x80000000U))return x;
 uint32_t k,p,h,pid,tid,tebpid,tebtid;
 if(!p44_u32(0xffdff124U,dir,&k)||k<0x80000000U||!p44_u32(k,dir,&h)||(h&255)!=6||!p44_u32(k+0x44,dir,&p)||p<0x80000000U||!p44_u32(p,dir,&h)||(h&255)!=3)return x;
 if(!p44_u32(k+0x1e0,dir,&pid)||!p44_u32(k+0x1e4,dir,&tid)||!pid||!tid||!p44_u32(p+0x94,dir,&h)||h!=pid)return x;
 if(p44_cpl()==3&&(!p44_u32(cpu_state.seg_fs.base+0x20,dir,&tebpid)||!p44_u32(cpu_state.seg_fs.base+0x24,dir,&tebtid)||tebpid!=pid||tebtid!=tid))return x;
 if(!p44_u32(p+0x80,dir,&x.pbirthlo)||!p44_u32(p+0x84,dir,&x.pbirthhi)||!p44_u32(k+0x1b0,dir,&x.tbirthlo)||!p44_u32(k+0x1b4,dir,&x.tbirthhi))return x;
 uint64_t pb=((uint64_t)x.pbirthhi<<32)|x.pbirthlo,tb=((uint64_t)x.tbirthhi<<32)|x.tbirthlo;
 if(!pb||tb<pb)return x;
 x.kthread=k;x.eprocess=p;x.pid=pid;x.tid=tid;x.status=1;return x;
}

#include "v58_owner_identity.h"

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
