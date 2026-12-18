
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#define VM_FLAG 2
static uint32_t cr0,CPL,CS;
static struct {uint32_t eflags;struct{uint32_t base;}seg_fs;}cpu_state;
static uint32_t addr[16],values[16],valid[16];
static int p34_byte(uint32_t a,uint32_t dir,uint8_t*out){(void)dir;for(int i=0;i<16;i++)if(valid[i]&&a>=addr[i]&&a<addr[i]+4){*out=(values[i]>>(8*(a-addr[i])))&255;return 1;}return 0;}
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

#include "v58_identity_diag.h"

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
