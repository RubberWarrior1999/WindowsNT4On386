"""Private counter with expected-window byte attestation and CR3 histograms."""
from pathlib import Path
import build_rva_profiler_v32 as base
ROOT=Path(__file__).resolve().parent
HEADER=r'''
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
'''
if __name__=='__main__':
    base.OUT=ROOT/'superopt-v34/profiler';base.HEADER=HEADER;base.main()
