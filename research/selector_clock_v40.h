/* Passive checkpoints. Page-table walks never fault pages into the guest.
 * Model TSC is an emulator clock, not a guest RDTSC or hardware measurement. */
typedef struct {uint32_t pc,id,n;uint8_t bytes[16];int next;} p40_point;
typedef struct {uint32_t id,pc,dir,esp,eax,cpl,args[4],readable;uint64_t tick;} p40_event;
static p40_point p40_points[2048];static int p40_hash[4096],p40_count,p40_initialized;
static p40_event p40_events[32768];static uint32_t p40_count_events,p40_overflow,p40_unreadable,p40_mismatch;
static char p40_output[2048];static uint64_t p40_epoch;
static int p40_read(uint32_t a,uint32_t dir,uint8_t*out,uint32_t n){for(uint32_t j=0;j<n;j++)if(!p34_byte(a+j,dir,out+j))return 0;return 1;}
static void p40_init(void){p40_initialized=1;const char*path=getenv("NT4_SELECTOR40_CFG");if(!path||strlen(path)>1900)return;FILE*f=fopen(path,"rb");if(!f)return;memset(p40_hash,0xff,sizeof(p40_hash));
 while(p40_count<2048){p40_point*p=&p40_points[p40_count];char hex[33];if(fscanf(f,"%x %x %32s",&p->pc,&p->id,hex)!=3)break;p->n=strlen(hex)/2;if(!p->n||p->n>16)break;for(uint32_t j=0;j<p->n;j++){unsigned b;sscanf(hex+2*j,"%2x",&b);p->bytes[j]=b;}unsigned h=(p->pc*2654435761U)&4095;p->next=p40_hash[h];p40_hash[h]=p40_count++;}fclose(f);snprintf(p40_output,sizeof(p40_output),"%s.clock.%s.jsonl",path,NT4_PROFILE_ENGINE);}
static void p40_before(uint32_t pc,uint32_t dir){if(!p40_initialized)p40_init();if(!p40_count)return;
 for(int at=p40_hash[(pc*2654435761U)&4095];at>=0;at=p40_points[at].next){p40_point*p=&p40_points[at];if(p->pc!=pc)continue;uint8_t actual[16];if(!p40_read(pc,dir,actual,p->n)){p40_unreadable++;continue;}if(memcmp(actual,p->bytes,p->n)){p40_mismatch++;continue;}if(p40_count_events>=32768){p40_overflow++;continue;}
 p40_event*e=&p40_events[p40_count_events++];memset(e,0,sizeof(*e));e->id=p->id;e->pc=pc;e->dir=dir;e->esp=cpu_state.regs[4].l;e->eax=cpu_state.regs[0].l;e->cpl=CS&3;e->tick=tsc;e->readable=p40_read(ss+e->esp,dir,(uint8_t*)e->args,16);
 }}
static void p40_flush(void){if(!p40_count)return;FILE*f=fopen(p40_output,"ab");if(!f)return;uint64_t epoch=++p40_epoch;fprintf(f,"{\"version\":40,\"epoch\":%" PRIu64 ",\"overflow\":%u,\"unreadable\":%u,\"mismatch\":%u,\"events\":[",epoch,p40_overflow,p40_unreadable,p40_mismatch);
 for(uint32_t i=0;i<p40_count_events;i++){p40_event*e=&p40_events[i];fprintf(f,"%s{\"id\":%u,\"pc\":%u,\"cr3\":%u,\"esp\":%u,\"eax\":%u,\"cpl\":%u,\"tick\":%" PRIu64 ",\"stack\":",i?",":"",e->id,e->pc,e->dir,e->esp,e->eax,e->cpl,e->tick);if(e->readable)fprintf(f,"[%u,%u,%u,%u]",e->args[0],e->args[1],e->args[2],e->args[3]);else fputs("null",f);fputc('}',f);}fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);}
