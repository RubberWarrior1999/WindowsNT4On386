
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

typedef struct { uint32_t target,cr3,esi,edi; uint64_t hits; } p35_poly_group;
static p35_poly_group p35_poly_groups[2048];
static int p35_poly_lookup[4096],p35_poly_count;
static uint32_t p35_poly_watch[4];
static uint64_t p35_poly_overflow;
static void p35_poly_init(void) {
    const char *p=getenv("NT4_POLY_PROFILE_PCS");
    for(int n=0;n<4 && p && *p;++n) {char *end;p35_poly_watch[n]=(uint32_t)strtoul(p,&end,16);if(end==p)break;p=*end ? end+1 : end;}
}
static void p35_poly_hit(uint32_t target,uint32_t pc,uint32_t dir) {
    int watched=0;for(int n=0;n<4;++n)if(p35_poly_watch[n]==pc)watched=1;if(!watched)return;
    uint32_t esi=cpu_state.regs[6].l,edi=cpu_state.regs[7].l;
    unsigned slot=(target*2654435761U ^ dir ^ esi*33U ^ edi)&4095;
    while(p35_poly_lookup[slot]) {
        p35_poly_group *g=&p35_poly_groups[p35_poly_lookup[slot]-1];
        if(g->target==target && g->cr3==dir && g->esi==esi && g->edi==edi){g->hits++;return;}slot=(slot+1)&4095;
    }
    if(p35_poly_count>=2048){p35_poly_overflow++;return;}
    p35_poly_groups[p35_poly_count]=(p35_poly_group){target,dir,esi,edi,1};p35_poly_lookup[slot]=++p35_poly_count;
}

static void nt4_p32_init(void) {
    const char *cfg=getenv("NT4_PROFILE_V32_CFG");nt4_p32_initialized=1;p35_poly_init();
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
    FILE *f=fopen(nt4_p32_output,"ab");if (!f)return;uint64_t epoch=++nt4_p32_epoch;
    fprintf(f,"{\"version\":35,\"engine\":\"%s\",\"epoch\":%" PRIu64 ",\"dispatch_prefix\":%" PRIu64 ",\"targets\":[",NT4_PROFILE_ENGINE,epoch,nt4_p32_retired);
    for(int i=0;i<nt4_p32_count;++i) {
        nt4_p32_target *t=&nt4_p32_targets[i];fprintf(f,"%s[%u,%u,%u,%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",%" PRIu64 ",[",i?",":"",t->id,t->pc,t->cr3,t->attempts,t->hits,t->mismatch,t->unreadable);
        int emitted=0;for(int j=0;j<16;++j)if(t->contexts[j].hits) {fprintf(f,"%s[%u,%" PRIu64 "]",emitted?",":"",t->contexts[j].cr3,t->contexts[j].hits);emitted++;}
        fprintf(f,"],%" PRIu64 "]",t->overflow);
    }
    fprintf(f, "],\"poly_groups\":[");
    for(int i=0;i<p35_poly_count;++i) {p35_poly_group *g=&p35_poly_groups[i];fprintf(f,"%s[%u,%u,%u,%u,%" PRIu64 "]",i?",":"",g->target,g->cr3,g->esi,g->edi,g->hits);}
    fprintf(f, "],\"poly_overflow\":%" PRIu64 ",\"end_epoch\":%" PRIu64 "}\n",p35_poly_overflow,epoch);fclose(f);
}
static inline void nt4_p32_retire(uint32_t pc,uint32_t before_cr3) {
    if(!nt4_p32_initialized)nt4_p32_init();if(!nt4_p32_count)return;nt4_p32_retired++;
    int slot=(pc*2654435761U)&8191;
    while(nt4_p32_lookup[slot]>=0) {
        nt4_p32_target *t=&nt4_p32_targets[nt4_p32_lookup[slot]];
        if(t->pc==pc && (!t->cr3 || t->cr3==before_cr3)) {
            t->attempts++;int valid=1;
            for(unsigned j=0;j<t->n;++j) {uint8_t actual;if(!p34_byte(pc+j,before_cr3,&actual)) {t->unreadable++;valid=0;break;}if(actual!=t->bytes[j]) {t->mismatch++;valid=0;break;}}
            if(valid) {t->hits++;p35_poly_hit(t->id,pc,before_cr3);int found=0;for(int j=0;j<16;++j)if(!t->contexts[j].hits || t->contexts[j].cr3==before_cr3) {t->contexts[j].cr3=before_cr3;t->contexts[j].hits++;found=1;break;}if(!found)t->overflow++;}
        }
        slot=(slot+1)&8191;
    }
    if(!(nt4_p32_retired&((1U<<22)-1)))nt4_p32_flush();
}
