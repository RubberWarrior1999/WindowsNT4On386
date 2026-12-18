#include "v58_identity_diag.h"
#include "v58_owner_identity.h"
static uint32_t v50_flags_before,v50_flags_after;
/* Read-only accurate386 observer. No architectural state or cycle writes. */
typedef struct {uint32_t pc,n,kind,reg,width;uint8_t bytes[16];} v49_target;
static v49_target v49_targets[64];static unsigned v49_nt,v49_init,v49_enabled,v49_active;
static FILE *v49_out;static uint64_t v49_count,v49_step_start;
static uint32_t v49_prepc,v49_predir,v49_regs0[8],v49_args[4],v49_operand,v49_word,v49_ok,v49_phys,v49_pte,v49_peb,v49_cpl0;
static int v49_event=-1,v49_fault,v49_sequential,v49_body;
static uint32_t v49_regs1[8];static p44_identity v49_id;
static uint32_t v49_phase_phys=0xffffffffU,v49_pcr_phys=0xffffffffU,v49_block,v49_target_tid,v49_target_k;
static uint64_t v49_bins[6],v49_steps,v49_faults,v49_irqs,v49_irq_cycles,v49_switches;static uint32_t v49_oldk,v49_stepk;
static int v49_category,v49_irq_current;
static int v49_translate(uint32_t a,uint32_t dir,uint32_t*pa,uint32_t*pte){
 uint32_t pd,pt;if(!(cr0&0x80000000U)){*pa=a;*pte=0;return (uint64_t)a+4<((uint64_t)mem_size<<10);}
 if(!p34_physical((dir&0xfffff000)+((a>>20)&0xffc),&pd)||!(pd&1)||(pd&0x80)||!p34_physical((pd&0xfffff000)+((a>>10)&0xffc),&pt)||!(pt&1))return 0;
 *pa=(pt&0xfffff000)+(a&4095);*pte=pt;return (uint64_t)*pa+4<((uint64_t)mem_size<<10)&&!(*pa>=0xa0000&&*pa<0x100000);
}
static void v49_regs(uint32_t*r){r[0]=EAX;r[1]=ECX;r[2]=EDX;r[3]=EBX;r[4]=ESP;r[5]=EBP;r[6]=ESI;r[7]=EDI;}
static void v49_block_end(uint64_t end){if(!v49_block||!v49_out)return;
 fprintf(v49_out,"{\"type\":\"block\",\"id\":%u,\"end_tsc\":%" PRIu64 ",\"bins\":[",v49_block,end);
 for(int i=0;i<6;i++)fprintf(v49_out,"%s%" PRIu64,i?",":"",v49_bins[i]);
 fprintf(v49_out,"],\"steps\":%" PRIu64 ",\"faults\":%" PRIu64 ",\"IRQ_deliveries\":%" PRIu64 ",\"IRQ_delivery_cycles\":%" PRIu64 ",\"PCR_changes\":%" PRIu64 "}\n",v49_steps,v49_faults,v49_irqs,v49_irq_cycles,v49_switches);fflush(v49_out);
}
static void v49_begin(uint32_t pc,uint32_t dir,uint8_t op){
 if(!v49_init){v49_init=1;const char*cfg=getenv("NT4_V49_TARGETS"),*out=getenv("NT4_V49_TRACE");if(out){v49_out=fopen(out,"wb");v49_enabled=!!v49_out;}if(cfg&&v49_enabled){FILE*f=fopen(cfg,"rb");if(f){while(v49_nt<64){v49_target*t=&v49_targets[v49_nt];char h[33];if(fscanf(f,"%x %u %u %u %u %32s",&t->pc,&t->n,&t->kind,&t->reg,&t->width,h)!=6)break;if(t->n>16||strlen(h)!=t->n*2)break;for(unsigned j=0;j<t->n;j++){unsigned b;sscanf(h+j*2,"%2x",&b);t->bytes[j]=b;}v49_nt++;}fclose(f);}}}
 v49_event=-1;v49_active=0;if(!v49_enabled)return;v49_step_start=tsc;v49_prepc=pc;v49_predir=dir;v49_cpl0=p44_cpl();v49_irq_current=0;
 if(v49_phase_phys==0xffffffffU&&(cr0&0x80000000U)&&pc>=0x61000000&&pc<0x61200000){uint32_t m,pte;if(p44_u32(0x69000050,dir,&m)&&m==0x49aab001)v49_translate(0x69000050,dir,&v49_phase_phys,&pte);}
 if(v49_phase_phys!=0xffffffffU){uint32_t phase[4];memcpy(phase,ram+v49_phase_phys,16);uint32_t now=phase[0]==0x49aab001&&phase[2]?phase[1]:0;
  if(now!=v49_block){v49_block_end(tsc);memset(v49_bins,0,sizeof(v49_bins));v49_steps=v49_faults=v49_irqs=v49_irq_cycles=v49_switches=0;v49_block=now;v49_target_tid=phase[3];v49_target_k=0;
   if(now){p44_identity x=p44_identify(dir);if(x.status&&x.tid==v49_target_tid)v49_target_k=x.kthread;fprintf(v49_out,"{\"type\":\"block_start\",\"id\":%u,\"start_tsc\":%" PRIu64 ",\"target_kthread\":%u,\"tid\":%u}\n",now,tsc,v49_target_k,v49_target_tid);}
  }
  if(now){v49_active=1;uint32_t pte;if(v49_pcr_phys==0xffffffffU)v49_translate(0xffdff124,dir,&v49_pcr_phys,&pte);v49_stepk=0;if(v49_pcr_phys!=0xffffffffU)memcpy(&v49_stepk,ram+v49_pcr_phys,4);if(v49_oldk&&v49_oldk!=v49_stepk)v49_switches++;v49_oldk=v49_stepk;
   if(op==0xf4)v49_category=4;else if(v49_cpl0==3){uint32_t tid=0;int ok=p44_u32(cpu_state.seg_fs.base+0x24,dir,&tid);v49_category=ok?(tid==v49_target_tid?0:1):5;}else v49_category=v49_target_k&&v49_stepk?(v49_stepk==v49_target_k?2:3):5;
  }
 }
 for(unsigned i=0;i<v49_nt;i++){v49_target*t=&v49_targets[i];if(t->pc!=pc)continue;int ok=1;for(unsigned j=0;j<t->n;j++){uint8_t b;if(!p34_byte(pc+j,dir,&b)||b!=t->bytes[j]){ok=0;break;}}if(!ok)continue;
  if(v49_count++>=100000)continue;v49_event=i;v49_regs(v49_regs0);v50_flags_before=v50_read_flags();memset(v49_args,0,sizeof(v49_args));for(int j=0;j<4;j++)p44_u32(ESP+4*j,dir,&v49_args[j]);v49_operand=t->kind==1?v49_args[0]:t->kind==2?ESI:t->kind==3?EDI:t->kind==4?ECX:0;
  v49_word=v49_ok=v49_pte=0;v49_phys=0xffffffffU;if(v49_operand){v49_ok=p44_u32(v49_operand,dir,&v49_word);v49_translate(v49_operand,dir,&v49_phys,&v49_pte);}v49_peb=0;p44_u32(cpu_state.seg_fs.base+0x30,dir,&v49_peb);v49_id=p44_identify(dir);v58_identity_capture(dir,&v49_id);v58_owner_capture(dir,&v49_id);break;
 }
}
static void v49_dispatch_done(int debit,int fault){if(!v49_enabled)return;v49_body=debit;v49_fault=fault;v49_sequential=(cs+cpu_state.pc==v49_prepc+(v49_event>=0?v49_targets[v49_event].n:0));if(v49_event>=0){v49_regs(v49_regs1);v50_flags_after=v50_read_flags();}}
static void v49_irq(int vector){if(v49_enabled&&vector>=0){v49_irq_current=vector;}}
static void v49_commit(void){if(!v49_enabled)return;uint64_t delta=tsc-v49_step_start;
 if(v49_active){v49_bins[v49_category]+=delta;v49_steps++;v49_faults+=!!v49_fault;if(v49_irq_current){v49_irqs++;int total=(int)delta;v49_irq_cycles+=total>v49_body?total-v49_body:0;}}
 if(v49_event<0)return;uint32_t after=0,ok=v49_operand?p44_u32(v49_operand,v49_predir,&after):0;v49_target*t=&v49_targets[v49_event];
 fprintf(v49_out,"{\"type\":\"event\",\"id\":%d,\"pc\":%u,\"dir\":%u,\"tsc\":%" PRIu64 ",\"delta\":%" PRIu64 ",\"body\":%d,\"fault\":%d,\"sequential\":%d,\"cpl\":%u,\"operand\":%u,\"word\":%u,\"readable\":%u,\"physical\":%u,\"pte\":%u,\"after\":%u,\"after_readable\":%u,\"peb\":%u,\"teb\":%u,\"identity\":[%u,%u,%u,%u,%u,%u,%u,%u,%u],\"before\":[",v49_event,t->pc,v49_predir,tsc,delta,v49_body,v49_fault,v49_sequential,v49_cpl0,v49_operand,v49_word,v49_ok,v49_phys,v49_pte,after,ok,v49_peb,cpu_state.seg_fs.base,v49_id.kthread,v49_id.eprocess,v49_id.pid,v49_id.tid,v49_id.pbirthlo,v49_id.pbirthhi,v49_id.tbirthlo,v49_id.tbirthhi,v49_id.status);
 for(int j=0;j<8;j++)fprintf(v49_out,"%s%u",j?",":"",v49_regs0[j]);fprintf(v49_out,"],\"after_regs\":[");for(int j=0;j<8;j++)fprintf(v49_out,"%s%u",j?",":"",v49_regs1[j]);fprintf(v49_out,"],\"args\":[%u,%u,%u,%u]",v49_args[0],v49_args[1],v49_args[2],v49_args[3]);
 v58_identity_print(v49_out);v58_owner_print(v49_out);
 fprintf(v49_out,",\"flags_before\":%u,\"flags_after\":%u",v50_flags_before,v50_flags_after);uint32_t lock=0,lp=0,lpt=0;int lok=v49_peb&&p44_u32(v49_peb+0xc4,v49_predir,&lock);if(lok)v49_translate(v49_peb+0xc4,v49_predir,&lp,&lpt);fprintf(v49_out,",\"PEB_c4\":[%u,%u,%u],\"memory\":[",lok,lock,lp);
 for(int j=0;j<16;j++){uint32_t w=0;int ok=v49_operand&&p44_u32(v49_operand+j*4,v49_predir,&w);fprintf(v49_out,"%s[%u,%u]",j?",":"",ok,w);}fprintf(v49_out,"]}\n");fflush(v49_out);
}
