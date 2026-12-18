/* Read-only phase/PC aggregates. Does not change cycles, flags or guest memory. */
typedef struct {uint32_t pc,n,id;uint8_t bytes[16];} v55_target;
typedef struct {uint32_t phase,target,cpl;uint64_t attempts,completed,faults,mismatch,body;uint32_t min,max;} v55_bucket;
static v55_target v55_targets[256];static v55_bucket v55_buckets[4096];
static int v55_lookup[1024],v55_nt,v55_nb,v55_ready,v55_current=-1,v55_fault;
static uint32_t v55_phase;static uint64_t v55_since_flush,v55_flush_hits=65536,v55_overflow,v55_negative_body;
static int32_t v55_body_cycles;static char v55_output[2048];static int v55_on;
static void v55_flush(void){
 if(!v55_on)return;FILE*f=fopen(v55_output,"wb");if(!f)return;
 fprintf(f,"{\"format\":\"NT4-V55-aggregate-1\",\"overflow\":%"PRIu64",\"negative_body\":%"PRIu64",\"buckets\":[",v55_overflow,v55_negative_body);
 for(int i=0;i<v55_nb;i++){v55_bucket*b=&v55_buckets[i];
  fprintf(f,"%s{\"phase\":%u,\"target\":%u,\"cpl\":%u,\"attempts\":%"PRIu64",\"completed\":%"PRIu64",\"faults\":%"PRIu64",\"byte_mismatch\":%"PRIu64",\"body_debit\":%"PRIu64",\"debit_min\":%u,\"debit_max\":%u}",i?",":"",b->phase,v55_targets[b->target].id,b->cpl,b->attempts,b->completed,b->faults,b->mismatch,b->body,b->min,b->max);
 }
 fprintf(f,"]}\n");fclose(f);v55_since_flush=0;
}
static void v55_init(void){
 v55_ready=1;const char*cfg=getenv("NT4_V55_TARGETS"),*out=getenv("NT4_V55_AGGREGATE"),*flush=getenv("NT4_V55_FLUSH_HITS");
 if(!cfg||!out||strlen(out)>=sizeof(v55_output))return;
 strcpy(v55_output,out);for(int i=0;i<1024;i++)v55_lookup[i]=-1;
 FILE*f=fopen(cfg,"rb");if(!f)return;
 while(v55_nt<256){v55_target*t=&v55_targets[v55_nt];char h[33];
  if(fscanf(f,"%x %u %u %32s",&t->pc,&t->n,&t->id,h)!=4)break;
  if(!t->n||t->n>16||strlen(h)!=t->n*2)break;
  for(unsigned j=0;j<t->n;j++){unsigned b;sscanf(h+j*2,"%2x",&b);t->bytes[j]=b;}
  unsigned slot=(t->pc*2654435761U)&1023;while(v55_lookup[slot]>=0)slot=(slot+1)&1023;
  v55_lookup[slot]=v55_nt++;
 }
 fclose(f);if(flush){uint64_t n=strtoull(flush,0,10);if(n)v55_flush_hits=n;}
 v55_on=v55_nt>0;if(v55_on)atexit(v55_flush);
}
static void v55_begin(uint32_t pc,uint32_t dir){
 if(!v55_ready)v55_init();v55_current=-1;if(!v55_on)return;
 if(v49_block!=v55_phase){v55_flush();v55_phase=v49_block;}
 unsigned slot=(pc*2654435761U)&1023;
 while(v55_lookup[slot]>=0){int target=v55_lookup[slot];v55_target*t=&v55_targets[target];
  if(t->pc==pc){uint32_t cpl=p44_cpl();int bucket=-1;
   for(int j=0;j<v55_nb;j++)if(v55_buckets[j].phase==v55_phase&&v55_buckets[j].target==(uint32_t)target&&v55_buckets[j].cpl==cpl){bucket=j;break;}
   if(bucket<0){if(v55_nb>=4096){v55_overflow++;return;}bucket=v55_nb++;v55_buckets[bucket]=(v55_bucket){v55_phase,(uint32_t)target,cpl,0,0,0,0,0,0xffffffffU,0};}
   v55_bucket*b=&v55_buckets[bucket];int match=1;
   for(unsigned j=0;j<t->n;j++){uint8_t byte;if(!p34_byte(pc+j,dir,&byte)||byte!=t->bytes[j]){match=0;break;}}
   if(!match){b->mismatch++;return;}b->attempts++;v55_current=bucket;v55_fault=1;v55_body_cycles=0;return;
  }
  slot=(slot+1)&1023;
 }
}
static void v55_dispatch_done(int debit,int fault){if(v55_current<0)return;v55_body_cycles=debit;v55_fault=fault;}
static void v55_commit(void){
 if(v55_current<0)return;v55_bucket*b=&v55_buckets[v55_current];
 if(v55_fault)b->faults++;else b->completed++;
 if(v55_body_cycles<0)v55_negative_body++;else{uint32_t n=(uint32_t)v55_body_cycles;b->body+=n;if(n<b->min)b->min=n;if(n>b->max)b->max=n;}
 if(++v55_since_flush>=v55_flush_hits)v55_flush();v55_current=-1;
}
