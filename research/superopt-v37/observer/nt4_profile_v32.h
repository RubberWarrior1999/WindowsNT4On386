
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
/* Bounded, non-mutating effective-address observer. Not a full MMU read trace. */
typedef struct { uint32_t pc,disp,n,width,addr16,kind,rep; int base,index,scale,seg; uint8_t bytes[16]; } p37_spec;
typedef struct { uint32_t pc,dir,src,dst,size,kind,aborted,cookie; uint64_t hits; } p37_event;
static p37_spec p37_specs[65536]; static int p37_lookup[131072],p37_count,p37_initialized,p37_pending=-1;
static uint32_t p37_regs[8],p37_segs[6],p37_dir,p37_pc,p37_df,p37_cookie_addr;
static uint32_t p37_ranges[64][2]; static int p37_range_count;
static p37_event p37_events[4096];static int p37_event_count;
static uint64_t p37_epochs,p37_unreadable,p37_mismatch,p37_overflow,p37_wrap,p37_checks;
static char p37_output[2048];
static void p37_init(void) {
 p37_initialized=1;const char *cfg=getenv("NT4_OBSERVER37_CFG"),*ranges=getenv("NT4_OBSERVER37_RANGES"),*cookie=getenv("NT4_OBSERVER37_COOKIE");
 if(cookie)p37_cookie_addr=(uint32_t)strtoul(cookie,0,16);if(!cfg||strlen(cfg)>1900||!ranges)return;
 FILE *f=fopen(ranges,"rb");if(!f)return;while(p37_range_count<64 && fscanf(f,"%x %x",&p37_ranges[p37_range_count][0],&p37_ranges[p37_range_count][1])==2)p37_range_count++;fclose(f);
 f=fopen(cfg,"rb");if(!f)return;memset(p37_lookup,0xff,sizeof(p37_lookup));
 while(p37_count<65536) {p37_spec *s=&p37_specs[p37_count];char bytes[33];
  if(fscanf(f,"%x %d %d %d %x %d %u %u %u %u %32s",&s->pc,&s->base,&s->index,&s->scale,&s->disp,&s->seg,&s->width,&s->addr16,&s->kind,&s->rep,bytes)!=11)break;
  s->n=(uint32_t)(strlen(bytes)/2);if(!s->n||s->n>15)break;for(unsigned j=0;j<s->n;j++){unsigned x;sscanf(bytes+j*2,"%2x",&x);s->bytes[j]=(uint8_t)x;}
  unsigned slot=(s->pc*2654435761U)&131071;while(p37_lookup[slot]>=0)slot=(slot+1)&131071;p37_lookup[slot]=p37_count++;
 }fclose(f);snprintf(p37_output,sizeof(p37_output),"%s.obs.%s.jsonl",cfg,NT4_PROFILE_ENGINE);
}
static void p37_before(uint32_t pc,uint32_t dir) {
 if(!p37_initialized)p37_init();p37_pending=-1;if(!p37_count)return;
 unsigned slot=(pc*2654435761U)&131071;
 while(p37_lookup[slot]>=0) {int n=p37_lookup[slot];p37_spec *s=&p37_specs[n];if(s->pc==pc){
   p37_checks++;for(unsigned j=0;j<s->n;j++){uint8_t b;if(!p34_byte(pc+j,dir,&b)){p37_unreadable++;return;}if(b!=s->bytes[j]){p37_mismatch++;return;}}
   p37_pending=n;for(int k=0;k<8;k++)p37_regs[k]=cpu_state.regs[k].l;
   p37_segs[0]=es;p37_segs[1]=cs;p37_segs[2]=ss;p37_segs[3]=ds;p37_segs[4]=cpu_state.seg_fs.base;p37_segs[5]=cpu_state.seg_gs.base;p37_df=cpu_state.flags&0x400;p37_dir=dir;p37_pc=pc;return;
  }slot=(slot+1)&131071;
 }
}
static int p37_watched(uint32_t a,uint32_t n) {for(int i=0;i<p37_range_count;i++)if((uint64_t)a+n>p37_ranges[i][0] && a<p37_ranges[i][1])return 1;return 0;}
static void p37_record(uint32_t src,uint32_t dst,uint32_t size,uint32_t kind,uint32_t aborted) {
 uint32_t cookie=0xffffffffU;if(p37_cookie_addr){uint8_t b[4];int ok=1;for(int j=0;j<4;j++)if(!p34_byte(p37_cookie_addr+j,p37_dir,b+j))ok=0;if(ok)memcpy(&cookie,b,4);}
 for(int n=0;n<p37_event_count;n++){p37_event *e=&p37_events[n];if(e->pc==p37_pc&&e->dir==p37_dir&&e->src==src&&e->dst==dst&&e->size==size&&e->kind==kind&&e->aborted==aborted&&e->cookie==cookie){e->hits++;return;}}
 if(p37_event_count>=4096){p37_overflow++;return;}p37_events[p37_event_count++]=(p37_event){p37_pc,p37_dir,src,dst,size,kind,aborted,cookie,1};
}
static void p37_after(void) {
 if(p37_pending<0)return;p37_spec *s=&p37_specs[p37_pending];p37_pending=-1;
 if(s->kind==3){p37_record(p37_regs[1],p37_regs[7],0,3,cpu_state.abrt!=0);return;}
 uint32_t mask=s->addr16?65535U:0xffffffffU;
 uint32_t off=((s->base<0?0:p37_regs[s->base])+(s->index<0?0:p37_regs[s->index])*s->scale+s->disp)&mask;
 uint32_t count=1;if(s->rep){count=((p37_regs[1]&mask)-(cpu_state.regs[1].l&mask))&mask;if(!count){if(cpu_state.abrt && p37_watched(p37_segs[s->seg]+off,s->width))p37_record(p37_segs[s->seg]+off,0,s->width,4,1);return;}}
 uint64_t size=(uint64_t)count*s->width;if(!size||size>0xffffffffU){p37_wrap++;return;}
 uint32_t back=s->kind==2&&p37_df?(count-1)*s->width:0;
 if(off<back || (uint64_t)off-back+size>(uint64_t)mask+1){p37_wrap++;return;}
 uint32_t src=p37_segs[s->seg]+off-back,dst=0;if(s->kind==2)dst=p37_segs[0]+(p37_regs[7]&mask)-back;
 if(p37_watched(src,(uint32_t)size))p37_record(src,dst,(uint32_t)size,s->kind,cpu_state.abrt!=0);
}
static void p37_flush(void) {
 if(!p37_count)return;FILE *f=fopen(p37_output,"ab");if(!f)return;uint64_t epoch=++p37_epochs;
 fprintf(f,"{\"version\":37,\"epoch\":%" PRIu64 ",\"configured_read_sites\":%d,\"checks\":%" PRIu64 ",\"mismatch\":%" PRIu64 ",\"unreadable\":%" PRIu64 ",\"overflow\":%" PRIu64 ",\"unresolved_wrap\":%" PRIu64 ",\"events\":[",epoch,p37_count,p37_checks,p37_mismatch,p37_unreadable,p37_overflow,p37_wrap);
 for(int n=0;n<p37_event_count;n++){p37_event *e=&p37_events[n];fprintf(f,"%s[%u,%u,%u,%u,%u,%u,%u,%u,%" PRIu64 "]",n?",":"",e->pc,e->dir,e->src,e->dst,e->size,e->kind,e->aborted,e->cookie,e->hits);}
 fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);
}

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
    p37_flush();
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
