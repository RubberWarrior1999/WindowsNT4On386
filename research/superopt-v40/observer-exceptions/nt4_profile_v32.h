
#include <inttypes.h>
typedef struct { uint32_t cr3; uint64_t hits; } p34_context;
typedef struct { uint32_t pc,cr3,id,n; uint8_t bytes[64]; uint64_t attempts,hits,mismatch,unreadable,overflow; p34_context contexts[16]; } nt4_p32_target;
static nt4_p32_target nt4_p32_targets[4096];
static int nt4_p32_lookup[8192],nt4_p32_count,nt4_p32_initialized;
static uint64_t nt4_p32_retired,nt4_p32_epoch;
static char nt4_p32_output[2048];
static int p34_physical(uint32_t a,uint32_t *value) {
    if ((uint64_t)a+4 > ((uint64_t)mem_size<<10) || (a>=0xa0000 && a<0x100000)) return 0;
    memcpy(value,ram+a,4); return 1;
}
static int p34_byte(uint32_t linear,uint32_t dir,uint8_t *value) {
    uint32_t physical=linear, pd, pt;
    if (cr0 & 0x80000000U) {
        if (!p34_physical((dir&0xfffff000U)+((linear>>20)&0xffc),&pd) || !(pd&1) || (pd&0x80)) return 0;
        if (!p34_physical((pd&0xfffff000U)+((linear>>10)&0xffc),&pt) || !(pt&1)) return 0;
        physical=(pt&0xfffff000U)+(linear&4095);
    }
    if ((uint64_t)physical>=((uint64_t)mem_size<<10) || (physical>=0xa0000 && physical<0x100000)) return 0;
    *value=ram[physical]; return 1;
}
/* Passive checkpoints. Page-table walks never fault pages into the guest.
 * Model TSC is an emulator clock, not a guest RDTSC or hardware measurement. */
typedef struct {uint32_t pc,id,n;uint8_t bytes[16];int next;} p40_point;
typedef struct {uint32_t id,pc,dir,esp,eax,cpl,args[4],readable,exception[20],context[16],exception_readable,context_readable;uint64_t tick;} p40_event;
static p40_point p40_points[2048];static int p40_hash[4096],p40_count,p40_initialized;
static p40_event p40_events[32768];static uint32_t p40_count_events,p40_overflow,p40_unreadable,p40_mismatch;
static uint32_t p40_exception_pc;static char p40_output[2048];static uint64_t p40_epoch;
static int p40_read(uint32_t a,uint32_t dir,uint8_t*out,uint32_t n){for(uint32_t j=0;j<n;j++)if(!p34_byte(a+j,dir,out+j))return 0;return 1;}
static void p40_init(void){p40_initialized=1;const char*ex=getenv("NT4_EXCEPTION40_PC");if(ex)p40_exception_pc=strtoul(ex,NULL,16);const char*path=getenv("NT4_SELECTOR40_CFG");if(!path||strlen(path)>1900)return;FILE*f=fopen(path,"rb");if(!f)return;memset(p40_hash,0xff,sizeof(p40_hash));
 while(p40_count<2048){p40_point*p=&p40_points[p40_count];char hex[33];if(fscanf(f,"%x %x %32s",&p->pc,&p->id,hex)!=3)break;p->n=strlen(hex)/2;if(!p->n||p->n>16)break;for(uint32_t j=0;j<p->n;j++){unsigned b;sscanf(hex+2*j,"%2x",&b);p->bytes[j]=b;}unsigned h=(p->pc*2654435761U)&4095;p->next=p40_hash[h];p40_hash[h]=p40_count++;}fclose(f);snprintf(p40_output,sizeof(p40_output),"%s.clock.%s.jsonl",path,NT4_PROFILE_ENGINE);}
static void p40_before(uint32_t pc,uint32_t dir){if(!p40_initialized)p40_init();if(!p40_count)return;
 for(int at=p40_hash[(pc*2654435761U)&4095];at>=0;at=p40_points[at].next){p40_point*p=&p40_points[at];if(p->pc!=pc)continue;uint8_t actual[16];if(!p40_read(pc,dir,actual,p->n)){p40_unreadable++;continue;}if(memcmp(actual,p->bytes,p->n)){p40_mismatch++;continue;}if(p40_count_events>=32768){p40_overflow++;continue;}
 p40_event*e=&p40_events[p40_count_events++];memset(e,0,sizeof(*e));e->id=p->id;e->pc=pc;e->dir=dir;e->esp=cpu_state.regs[4].l;e->eax=cpu_state.regs[0].l;e->cpl=CS&3;e->tick=tsc;e->readable=p40_read(ss+e->esp,dir,(uint8_t*)e->args,16);if(pc==p40_exception_pc&&e->readable){e->exception_readable=p40_read(e->args[1],dir,(uint8_t*)e->exception,80);e->context_readable=p40_read(e->args[2]+0x9c,dir,(uint8_t*)e->context,64);}
 }}
static void p40_flush(void){if(!p40_count)return;FILE*f=fopen(p40_output,"ab");if(!f)return;uint64_t epoch=++p40_epoch;fprintf(f,"{\"version\":40,\"epoch\":%" PRIu64 ",\"overflow\":%u,\"unreadable\":%u,\"mismatch\":%u,\"events\":[",epoch,p40_overflow,p40_unreadable,p40_mismatch);
 for(uint32_t i=0;i<p40_count_events;i++){p40_event*e=&p40_events[i];fprintf(f,"%s{\"id\":%u,\"pc\":%u,\"cr3\":%u,\"esp\":%u,\"eax\":%u,\"cpl\":%u,\"tick\":%" PRIu64 ",\"stack\":",i?",":"",e->id,e->pc,e->dir,e->esp,e->eax,e->cpl,e->tick);if(e->readable)fprintf(f,"[%u,%u,%u,%u]",e->args[0],e->args[1],e->args[2],e->args[3]);else fputs("null",f);fputs(",\"exception_record\":",f);if(e->exception_readable){fputc('[',f);for(unsigned j=0;j<20;j++)fprintf(f,"%s%u",j?",":"",e->exception[j]);fputc(']',f);}else fputs("null",f);fputs(",\"context_gpr_pc\":",f);if(e->context_readable){fputc('[',f);for(unsigned j=0;j<16;j++)fprintf(f,"%s%u",j?",":"",e->context[j]);fputc(']',f);}else fputs("null",f);fputc('}',f);}fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);}

static void nt4_p32_init(void) {
    const char *cfg=getenv("NT4_PROFILE_V32_CFG");nt4_p32_initialized=1;
    if (!cfg || strlen(cfg)>1900) return;
    FILE *f=fopen(cfg,"rb");if (!f) return;
    memset(nt4_p32_lookup,0xff,sizeof(nt4_p32_lookup));
    while (nt4_p32_count<4096) {
        unsigned pc,cr3_filter,id;char bytes[129];
        if (fscanf(f,"%x %x %x %128s",&pc,&cr3_filter,&id,bytes)!=4) break;
        size_t n=strlen(bytes);if (!n || (n&1) || n>128) break;
        nt4_p32_target *t=&nt4_p32_targets[nt4_p32_count];t->pc=pc;t->cr3=cr3_filter;t->id=id;t->n=(uint32_t)(n/2);
        for (unsigned j=0;j<t->n;++j) {unsigned byte=0;if (sscanf(bytes+2*j,"%2x",&byte)!=1) {fclose(f);return;} t->bytes[j]=(uint8_t)byte;}
        int slot=(pc*2654435761U)&8191;while(nt4_p32_lookup[slot]>=0)slot=(slot+1)&8191;nt4_p32_lookup[slot]=nt4_p32_count++;
    }
    fclose(f);snprintf(nt4_p32_output,sizeof(nt4_p32_output),"%s.%s.jsonl",cfg,NT4_PROFILE_ENGINE);
}
static void nt4_p32_flush(void) {
 p40_flush();
    FILE *f=fopen(nt4_p32_output,"ab");if (!f)return;uint64_t epoch=++nt4_p32_epoch;
    fprintf(f,"{\"version\":34,\"engine\":\"%s\",\"epoch\":%" PRIu64 ",\"dispatch_prefix\":%" PRIu64 ",\"targets\":[",NT4_PROFILE_ENGINE,epoch,nt4_p32_retired);
    for(int i=0;i<nt4_p32_count;++i) {
        nt4_p32_target *t=&nt4_p32_targets[i];fprintf(f,"%s[%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",[",i?",":"",t->id,t->pc,t->cr3,t->attempts,t->hits,t->mismatch,t->unreadable);
        int emitted=0;for(int j=0;j<16;++j)if(t->contexts[j].hits) {fprintf(f,"%s[%u,%" PRIu64 "]",emitted?",":"",t->contexts[j].cr3,t->contexts[j].hits);emitted++;}
        fprintf(f,"],%" PRIu64 "]",t->overflow);
    }
    fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);
}
static inline void nt4_p32_retire(uint32_t pc,uint32_t before_cr3) {
    if(!nt4_p32_initialized)nt4_p32_init();if(!nt4_p32_count)return;nt4_p32_retired++;
    int slot=(pc*2654435761U)&8191;
    while(nt4_p32_lookup[slot]>=0) {
        nt4_p32_target *t=&nt4_p32_targets[nt4_p32_lookup[slot]];
        if(t->pc==pc && (!t->cr3 || t->cr3==before_cr3)) {
            t->attempts++;int valid=1;
            for(unsigned j=0;j<t->n;++j) {uint8_t actual;if(!p34_byte(pc+j,before_cr3,&actual)) {t->unreadable++;valid=0;break;}if(actual!=t->bytes[j]) {t->mismatch++;valid=0;break;}}
            if(valid) {t->hits++;int found=0;for(int j=0;j<16;++j)if(!t->contexts[j].hits || t->contexts[j].cr3==before_cr3) {t->contexts[j].cr3=before_cr3;t->contexts[j].hits++;found=1;break;}if(!found)t->overflow++;}
        }
        slot=(slot+1)&8191;
    }
    if(!(nt4_p32_retired&((1U<<22)-1)))nt4_p32_flush();
}
