/* Bounded read-only entry context probe. No CPU/RAM/cycle writes. */
typedef struct {uint32_t phase,ret,properties,segments[28];uint64_t hits;uint32_t example[24];} v57_context_bucket;
static v57_context_bucket v57_context_buckets[2048];
static uint32_t v57_context_n,v57_context_ready,v57_context_on,v57_context_phase,v57_context_pc=0x801f2c40U;
static uint64_t v57_context_hits,v57_context_mismatch,v57_context_overflow,v57_context_flush_every=4096;
static char v57_context_output[2048];
static void v57_context_flush(void){
 if(!v57_context_on)return;FILE*f=fopen(v57_context_output,"wb");if(!f)return;
 fprintf(f,"{\"format\":\"NT4-v57-domain-context-1\",\"target_PC\":%u,\"hits\":%"PRIu64",\"byte_mismatch\":%"PRIu64",\"overflow\":%"PRIu64",\"buckets\":[",v57_context_pc,v57_context_hits,v57_context_mismatch,v57_context_overflow);
 for(unsigned i=0;i<v57_context_n;i++){v57_context_bucket*b=&v57_context_buckets[i];fprintf(f,"%s{\"phase\":%u,\"return_PC\":%u,\"properties\":%u,\"hits\":%"PRIu64",\"segments_and_TR\":[",i?",":"",b->phase,b->ret,b->properties,b->hits);
  for(unsigned j=0;j<28;j++)fprintf(f,"%s%u",j?",":"",b->segments[j]);fprintf(f,"],\"first_example\":[");for(unsigned j=0;j<24;j++)fprintf(f,"%s%u",j?",":"",b->example[j]);fprintf(f,"]}");
 }fprintf(f,"]}\n");fclose(f);
}
static void v57_context_init(void){
 v57_context_ready=1;const char*out=getenv("NT4_V57_CONTEXT_TRACE"),*pc=getenv("NT4_V57_CONTEXT_PC"),*flush=getenv("NT4_V57_CONTEXT_FLUSH");
 if(!out||strlen(out)>=sizeof(v57_context_output))return;strcpy(v57_context_output,out);if(pc)v57_context_pc=strtoul(pc,0,16);if(flush){uint64_t n=strtoull(flush,0,10);if(n)v57_context_flush_every=n;}
 v57_context_on=1;atexit(v57_context_flush);
}
#define V57_CACHE(k,s) do{segments[k]=cpu_state.seg_##s.seg;segments[k+1]=cpu_state.seg_##s.base;segments[k+2]=cpu_state.seg_##s.limit;segments[k+3]=cpu_state.seg_##s.limit_low;segments[k+4]=cpu_state.seg_##s.limit_high;segments[k+5]=cpu_state.seg_##s.access;segments[k+6]=cpu_state.seg_##s.ar_high;}while(0)
static void v57_context_begin(uint32_t pc,uint32_t dir){
 if(!v57_context_ready)v57_context_init();if(!v57_context_on)return;
 if(v57_context_phase!=v49_block){v57_context_flush();v57_context_phase=v49_block;}
 if(pc!=v57_context_pc)return;
 static const uint8_t expected[10]={0x55,0x89,0xe5,0x81,0xec,0xa0,0,0,0,0x53};
 for(unsigned j=0;j<10;j++){uint8_t value;if(!p34_byte(pc+j,dir,&value)||value!=expected[j]){v57_context_mismatch++;return;}}
 uint32_t segments[28];V57_CACHE(0,ss);V57_CACHE(7,ds);V57_CACHE(14,es);segments[21]=tr.seg;segments[22]=tr.base;segments[23]=tr.limit;segments[24]=tr.limit_low;segments[25]=tr.limit_high;segments[26]=tr.access;segments[27]=tr.ar_high;
 uint32_t properties=0,args[5]={0},context[9]={0},lin=cpu_state.seg_ss.base+ESP;
 int argok=1,ctxok=1;for(unsigned j=0;j<5;j++)if(!p44_u32(lin+4*j,dir,&args[j]))argok=0;
 if(argok)properties|=1;for(unsigned j=0;j<9;j++)if(!argok||!p44_u32(cpu_state.seg_ds.base+args[2]+4*j,dir,&context[j]))ctxok=0;
 if(ctxok)properties|=2;if(argok&&args[2]==ESP+20)properties|=4;if(argok&&args[2]==EBP)properties|=8;
 if(p44_cpl()==0)properties|=16;uint32_t flags=v50_read_flags();if(!(flags&0x200))properties|=32;
 int flat=1;for(unsigned j=0;j<21;j+=7)if(segments[j+1]||segments[j+2]!=0xffffffffU||segments[j+3]||segments[j+4]!=0xffffffffU||(segments[j+5]&0x9a)!=0x92)flat=0;
 if(flat)properties|=64;
 uint32_t pa[4]={0},pte[4]={0};uint32_t va[4]={cpu_state.seg_ss.base+ESP-180,cpu_state.seg_ss.base+ESP-1,cpu_state.seg_ds.base+args[2],cpu_state.seg_ds.base+args[2]+35};
 for(unsigned j=0;j<4;j++)if(v49_translate(va[j],dir,&pa[j],&pte[j]))properties|=128U<<j;
 if(!(flags&0x400))properties|=2048;if(cr0&0x80000000U)properties|=4096;if(!(ESP&3))properties|=8192;if(ESP>=180U&&ESP<=0xffffffc8U)properties|=16384;if(argok&&ctxok&&context[3]==args[2]+32U)properties|=32768;
 unsigned bucket=v57_context_n;
 for(unsigned j=0;j<v57_context_n;j++){v57_context_bucket*b=&v57_context_buckets[j];if(b->phase==v57_context_phase&&b->ret==args[0]&&b->properties==properties&&!memcmp(b->segments,segments,sizeof(segments))){bucket=j;break;}}
 if(bucket==v57_context_n){if(v57_context_n>=2048){v57_context_overflow++;return;}v57_context_bucket*b=&v57_context_buckets[v57_context_n++];memset(b,0,sizeof(*b));b->phase=v57_context_phase;b->ret=args[0];b->properties=properties;memcpy(b->segments,segments,sizeof(segments));
  b->example[0]=dir;b->example[1]=ESP;b->example[2]=EBP;b->example[3]=flags;for(unsigned j=0;j<5;j++)b->example[4+j]=args[j];for(unsigned j=0;j<9;j++)b->example[9+j]=context[j];for(unsigned j=0;j<4;j++)b->example[18+j]=pte[j];b->example[22]=p44_cpl();b->example[23]=pc;
 }
 v57_context_buckets[bucket].hits++;v57_context_hits++;
 if(v57_context_hits==1||v57_context_hits%v57_context_flush_every==0)v57_context_flush();
}
#undef V57_CACHE
