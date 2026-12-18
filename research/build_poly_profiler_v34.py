"""Private per-parameter counters for the four PolyText function entry windows."""
from pathlib import Path
import build_rva_profiler_v32 as base
from build_profiler_v34 import HEADER
ROOT=Path(__file__).resolve().parent
EXTRA=r'''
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
'''
def main():
    text=HEADER.replace('static void nt4_p32_init(void)',EXTRA+'\nstatic void nt4_p32_init(void)',1)
    text=text.replace('nt4_p32_initialized=1;','nt4_p32_initialized=1;p35_poly_init();',1)
    text=text.replace('if(valid) {t->hits++;','if(valid) {t->hits++;p35_poly_hit(t->id,pc,before_cr3);',1)
    text=text.replace('\\"version\\":34','\\"version\\":35',1)
    old='    fprintf(f, "],\\\"end_epoch\\\":%" PRIu64 "}\\n",epoch);fclose(f);'
    # Keep the ordinary target record schema, and add independent cookie groups.
    line=next(line for line in text.splitlines() if 'end_epoch' in line)
    replacement=r'''    fprintf(f, "],\"poly_groups\":[");
    for(int i=0;i<p35_poly_count;++i) {p35_poly_group *g=&p35_poly_groups[i];fprintf(f,"%s[%u,%u,%u,%u,%" PRIu64 "]",i?",":"",g->target,g->cr3,g->esi,g->edi,g->hits);}
    fprintf(f, "],\"poly_overflow\":%" PRIu64 ",\"end_epoch\":%" PRIu64 "}\n",p35_poly_overflow,epoch);fclose(f);'''
    # This is C source, not a nested JSON string.
    text=text.replace(line,replacement)
    base.OUT=ROOT/'superopt-v34/poly-profiler';base.HEADER=text;base.main()
    import json
    file=base.OUT/'manifest.json';meta=json.loads(file.read_text());meta.pop('flush_interval_retired',None);meta.update(flush_interval_dispatches=1<<22,poly_groups_key=['target_id','CR3','ESI_parameter_array','EDI_element_count'],poly_group_capacity=2048,not_physical_retirement_or_time=True);file.write_text(json.dumps(meta,indent=2)+'\n')
if __name__=='__main__':main()
