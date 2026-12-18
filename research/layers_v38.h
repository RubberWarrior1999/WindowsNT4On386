/* Byte-layer observations, attributed only to configured, attested writers.
 * Uninstrumented stores, aliases and unreadable spans remain unresolved. */
typedef struct {uint32_t id,pc,n,entry,writer,compatible,native,finish,state;uint8_t disk[64];} p38_watch;
typedef struct {uint32_t pc,watch,kind,n;uint8_t bytes[16];int next;} p38_key;
typedef struct {uint32_t id,pc,dir,phase,source,destination,count,aborted,state,cpl,n,before_readable,after_readable;uint64_t sequence;uint8_t before[64],after[64];} p38_event;
typedef struct {uint32_t id,dir,state,n;uint8_t bytes[64];uint64_t attempts,hits,aborted;} p38_variant;
static p38_watch p38_watches[32];static p38_key p38_keys[192];static int p38_hash[2048],p38_nwatch,p38_nkey,p38_init_done;
static p38_event p38_events[4096],p38_pending[32];static int p38_nevent,p38_npending;
static p38_variant p38_variants[256];static int p38_nvariant,p38_active_variants[32],p38_nactive;
static uint64_t p38_sequence,p38_epoch,p38_unreadable,p38_mismatch,p38_overflow;static char p38_output[2048];
static int p38_read(uint32_t pc,uint32_t dir,uint8_t *out,uint32_t n){for(uint32_t i=0;i<n;i++)if(!p34_byte(pc+i,dir,out+i)){p38_unreadable++;return 0;}return 1;}
static uint32_t p38_state(p38_watch*w,uint32_t dir){uint32_t n=0xffffffffU;if(w->state)p38_read(w->state,dir,(uint8_t*)&n,4);return n;}
static void p38_init(void){
 p38_init_done=1;const char*path=getenv("NT4_LAYERS38_CFG");if(!path||strlen(path)>1900)return;FILE*f=fopen(path,"rb");if(!f)return;memset(p38_hash,0xff,sizeof(p38_hash));
 while(p38_nwatch<32){p38_watch*w=&p38_watches[p38_nwatch];char disk[129],sigs[5][33];
  if(fscanf(f,"%x %x %u %x %x %x %x %x %x %128s %32s %32s %32s %32s %32s",&w->id,&w->pc,&w->n,&w->entry,&w->writer,&w->compatible,&w->native,&w->finish,&w->state,disk,sigs[0],sigs[1],sigs[2],sigs[3],sigs[4])!=15)break;
  if(!w->n||w->n>64||strlen(disk)!=2*w->n)break;for(uint32_t j=0;j<w->n;j++){unsigned v;sscanf(disk+2*j,"%2x",&v);w->disk[j]=(uint8_t)v;}
  uint32_t pcs[6]={w->pc,w->entry,w->writer,w->compatible,w->native,w->finish};
  for(int j=0;j<6;j++){if(!pcs[j])continue;p38_key*k=&p38_keys[p38_nkey];k->pc=pcs[j];k->watch=p38_nwatch;k->kind=j;k->n=j?(uint32_t)strlen(sigs[j-1])/2:0;
   for(uint32_t t=0;t<k->n;t++){unsigned v;sscanf(sigs[j-1]+2*t,"%2x",&v);k->bytes[t]=(uint8_t)v;}unsigned h=(k->pc*2654435761U)&2047;k->next=p38_hash[h];p38_hash[h]=p38_nkey++;}
  p38_nwatch++;
 }fclose(f);snprintf(p38_output,sizeof(p38_output),"%s.layers.%s.jsonl",path,NT4_PROFILE_ENGINE);
}
static void p38_push(p38_event*e){if(p38_nevent>=4096){p38_overflow++;return;}p38_events[p38_nevent++]=*e;}
static void p38_before(uint32_t pc,uint32_t dir){
 if(!p38_init_done)p38_init();p38_npending=0;p38_nactive=0;if(!p38_nwatch)return;p38_sequence++;
 for(int at=p38_hash[(pc*2654435761U)&2047];at>=0;at=p38_keys[at].next){p38_key*k=&p38_keys[at];if(k->pc!=pc)continue;p38_watch*w=&p38_watches[k->watch];uint8_t buf[64];
  if(k->n){if(!p38_read(pc,dir,buf,k->n))continue;if(memcmp(buf,k->bytes,k->n)){p38_mismatch++;continue;}}
  if(k->kind==2){uint64_t dest=(uint64_t)es+cpu_state.regs[7].l,count=cpu_state.regs[1].l;if((cpu_state.flags&0x400)||!count||dest+count>0x100000000ULL)continue;if(dest+count<=w->pc||dest>=(uint64_t)w->pc+w->n)continue;}
  p38_event e={0};e.id=w->id;e.pc=pc;e.dir=dir;e.phase=k->kind;e.n=w->n;e.sequence=p38_sequence;e.state=p38_state(w,dir);e.cpl=CS&3;
  e.before_readable=p38_read(w->pc,dir,e.before,w->n);e.after_readable=e.before_readable;memcpy(e.after,e.before,w->n);
  if(!e.before_readable && k->kind==0)continue;
  if(k->kind==0){int found=-1;for(int i=0;i<p38_nvariant;i++){p38_variant*v=&p38_variants[i];if(v->id==w->id&&v->dir==dir&&v->state==e.state&&v->n==w->n&&!memcmp(v->bytes,e.before,w->n)){found=i;break;}}
   if(found<0){if(p38_nvariant>=256){p38_overflow++;continue;}found=p38_nvariant++;p38_variant*v=&p38_variants[found];v->id=w->id;v->dir=dir;v->state=e.state;v->n=w->n;memcpy(v->bytes,e.before,w->n);}
   p38_variants[found].attempts++;p38_active_variants[p38_nactive++]=found;continue;
  }
  if(k->kind==2){e.source=ds+cpu_state.regs[6].l;e.destination=es+cpu_state.regs[7].l;e.count=cpu_state.regs[1].l;p38_pending[p38_npending++]=e;}else p38_push(&e);
 }
}
static void p38_after(void){
 for(int n=0;n<p38_nactive;n++){p38_variant*v=&p38_variants[p38_active_variants[n]];if(cpu_state.abrt)v->aborted++;else v->hits++;}p38_nactive=0;
 for(int i=0;i<p38_npending;i++){p38_event*e=&p38_pending[i];p38_watch*w=NULL;for(int j=0;j<p38_nwatch;j++)if(p38_watches[j].id==e->id){w=&p38_watches[j];break;}if(!w)continue;e->aborted=cpu_state.abrt!=0;e->count-=cpu_state.regs[1].l;e->after_readable=p38_read(w->pc,e->dir,e->after,w->n);p38_push(e);}p38_npending=0;
}
static void p38_hex(FILE*f,uint8_t*b,uint32_t n){fputc('"',f);for(uint32_t i=0;i<n;i++)fprintf(f,"%02x",b[i]);fputc('"',f);}
static void p38_flush(void){
 if(!p38_nwatch)return;FILE*f=fopen(p38_output,"ab");if(!f)return;uint64_t epoch=++p38_epoch;
 fprintf(f,"{\"version\":38,\"epoch\":%" PRIu64 ",\"unreadable\":%" PRIu64 ",\"mismatch\":%" PRIu64 ",\"overflow\":%" PRIu64 ",\"events\":[",epoch,p38_unreadable,p38_mismatch,p38_overflow);
 for(int i=0;i<p38_nevent;i++){p38_event*e=&p38_events[i];fprintf(f,"%s{\"id\":%u,\"pc\":%u,\"cr3\":%u,\"phase\":%u,\"source\":%u,\"destination\":%u,\"copied\":%u,\"aborted\":%u,\"state\":%u,\"cpl\":%u,\"before_readable\":%u,\"after_readable\":%u,\"sequence\":%" PRIu64 ",\"before\":",i?",":"",e->id,e->pc,e->dir,e->phase,e->source,e->destination,e->count,e->aborted,e->state,e->cpl,e->before_readable,e->after_readable,e->sequence);if(e->before_readable)p38_hex(f,e->before,e->n);else fputs("null",f);fputs(",\"after\":",f);if(e->after_readable)p38_hex(f,e->after,e->n);else fputs("null",f);fputc('}',f);}
 fputs("],\"variants\":[",f);for(int i=0;i<p38_nvariant;i++){p38_variant*v=&p38_variants[i];fprintf(f,"%s{\"id\":%u,\"cr3\":%u,\"state\":%u,\"attempts\":%" PRIu64 ",\"hits\":%" PRIu64 ",\"aborted\":%" PRIu64 ",\"bytes\":",i?",":"",v->id,v->dir,v->state,v->attempts,v->hits,v->aborted);p38_hex(f,v->bytes,v->n);fputc('}',f);}
 fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",epoch);fclose(f);
}
