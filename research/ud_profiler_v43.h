/* Passive bounded opcode/#UD counters. No guest memory writes or page-ins. */
typedef struct {uint32_t pc,dir,teb,cpl,kind,n,phase;uint8_t bytes[8];uint64_t attempts,uds,dispatch_cycles,returns,return_ticks,first,last;int pending;uint64_t start;} p43_row;
static p43_row p43_rows[8192];static int p43_hash[16384],p43_next[8192],p43_count,p43_init_done;
static uint64_t p43_dispatches,p43_epoch,p43_overflow,p43_unreadable;static char p43_path[2048];
static uint32_t p43_phase_address;
static p43_row*p43_add(uint32_t,uint32_t,uint32_t,uint32_t,uint32_t,uint8_t*,uint32_t);
typedef struct {p43_row*row;uint64_t tick;} p43_dispatch;
static void p43_fallback_here(void);
#ifdef NT4_43_MAIN
p43_dispatch nt4_ud43_current;
void(*nt4_ud43_fallback)(void);
void nt4_ud43_signal(void){p43_row*r=nt4_ud43_current.row;if(!r&&nt4_ud43_fallback){nt4_ud43_fallback();r=nt4_ud43_current.row;}if(r){r->uds++;if(!r->pending){r->pending=1;r->start=tsc;}}}
#else
extern p43_dispatch nt4_ud43_current;
extern void(*nt4_ud43_fallback)(void);
#endif
static void p43_init(void){p43_init_done=1;memset(p43_hash,0xff,sizeof(p43_hash));const char*q=getenv("NT4_UD43_PHASE");if(q)p43_phase_address=strtoul(q,NULL,16);const char*p=getenv("NT4_UD43_OUTPUT");if(p&&strlen(p)<1900)snprintf(p43_path,sizeof(p43_path),"%s.%s.jsonl",p,NT4_PROFILE_ENGINE);}
static int p43_kind(uint32_t pc,uint32_t dir,uint8_t*b,uint32_t*n){
 uint8_t x;uint32_t i=0;*n=0;
 for(;i<15;i++){if(!p34_byte(pc+i,dir,&x)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=x;
  if(x==0xf0||x==0xf2||x==0xf3||x==0x66||x==0x67||x==0x26||x==0x2e||x==0x36||x==0x3e||x==0x64||x==0x65)continue;
  if(x!=0x0f)return 0;if(!p34_byte(pc+ ++i,dir,&x)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=x;
  if(x==0xb0||x==0xb1)return 1;if(x==0xc0||x==0xc1)return 2;if(x>=0xc8&&x<=0xcf)return 3;
  if(x==0xa2)return 6;if(x==0x31)return 7;
  if(x==0xc7||x==0x01){uint8_t mod;if(!p34_byte(pc+ ++i,dir,&mod)){p43_unreadable++;return 0;}if(i<8)b[(*n)++]=mod;
    if(x==0xc7&&((mod>>3)&7)==1)return 4;if(x==0x01&&((mod>>3)&7)==7)return 5;}
  return 0;
 }return 0;
}
static p43_row*p43_add(uint32_t pc,uint32_t dir,uint32_t teb,uint32_t cpl,uint32_t kind,uint8_t*b,uint32_t n){
 uint32_t stage=0,magic=0;if(p43_phase_address){uint8_t*t=(uint8_t*)&magic;int ok=1;for(int i=0;i<4;i++)if(!p34_byte(p43_phase_address+i,dir,t+i))ok=0;if(ok&&magic==0x43a0d00d){t=(uint8_t*)&stage;for(int i=0;i<4;i++)if(!p34_byte(p43_phase_address+4+i,dir,t+i))stage=0;}}
 unsigned slot=(pc*2654435761U ^ dir ^ teb ^ kind ^ stage)&16383;
 for(int j=p43_hash[slot];j>=0;j=p43_next[j]){p43_row*r=&p43_rows[j];if(r->pc==pc&&r->dir==dir&&r->teb==teb&&r->cpl==cpl&&r->kind==kind&&r->phase==stage&&r->n==n&&!memcmp(r->bytes,b,n))return r;}
 if(p43_count==8192){p43_overflow++;return NULL;}int j=p43_count++;p43_row*r=&p43_rows[j];memset(r,0,sizeof(*r));r->pc=pc;r->dir=dir;r->teb=teb;r->cpl=cpl;r->kind=kind;r->phase=stage;r->n=n;memcpy(r->bytes,b,n);p43_next[j]=p43_hash[slot];p43_hash[slot]=j;return r;
}
static uint32_t p43_pending;
static uint32_t p43_last_cpl=~0U,p43_last_dir,p43_last_teb;
static void p43_fallback_here(void){if(!*p43_path)return;uint8_t b[8];uint32_t n=0;for(;n<8;n++)if(!p34_byte(cs+cpu_state.oldpc+n,cr3,b+n))break;p43_row*r=p43_add(cs+cpu_state.oldpc,cr3,cpu_state.seg_fs.base,CS&3,99,b,n);if(r){r->attempts++;if(r->attempts==1)r->first=tsc;r->last=tsc;nt4_ud43_current.row=r;}}
static void p43_before(uint32_t pc,uint32_t dir,uint32_t opcode){
 if(!p43_init_done)p43_init();nt4_ud43_fallback=p43_fallback_here;nt4_ud43_current.row=NULL;if(!*p43_path)return;p43_dispatches++;
 uint32_t cpl=CS&3,teb=cpu_state.seg_fs.base;
 int context_changed=cpl!=p43_last_cpl||dir!=p43_last_dir||teb!=p43_last_teb;
 p43_last_cpl=cpl;p43_last_dir=dir;p43_last_teb=teb;
 /* Scan pending returns only on CPL3 entry; the flag is recomputed lazily. */
 if(cpl==3&&p43_pending&&context_changed){uint32_t left=0;for(int j=0;j<p43_count;j++){p43_row*r=&p43_rows[j];if(!r->pending||r->cpl!=3)continue;if(r->dir==dir&&r->teb==teb){r->returns++;r->return_ticks+=tsc-r->start;r->pending=0;}else left++;}p43_pending=left;}
 uint8_t op=opcode&255;if(op!=0x0f&&op!=0xf0&&op!=0xf2&&op!=0xf3&&op!=0x66&&op!=0x67&&op!=0x26&&op!=0x2e&&op!=0x36&&op!=0x3e&&op!=0x64&&op!=0x65)return;
 uint8_t bytes[8];uint32_t n,kind=p43_kind(pc,dir,bytes,&n);if(!kind)return;
 p43_row*r=p43_add(pc,dir,teb,cpl,kind,bytes,n);if(!r)return;r->attempts++;if(r->attempts==1)r->first=tsc;r->last=tsc;nt4_ud43_current.row=r;nt4_ud43_current.tick=tsc;
}
static void p43_after(int debit){p43_row*r=nt4_ud43_current.row;if(r){if(debit>=0)r->dispatch_cycles+=debit;if(r->pending&&r->cpl==3)p43_pending=1;}nt4_ud43_current.row=NULL;}
static void p43_flush(void){if(!*p43_path)return;FILE*f=fopen(p43_path,"ab");if(!f)return;uint64_t ep=++p43_epoch;fprintf(f,"{\"version\":43,\"epoch\":%" PRIu64 ",\"dispatches\":%" PRIu64 ",\"overflow\":%" PRIu64 ",\"unreadable\":%" PRIu64 ",\"rows\":[",ep,p43_dispatches,p43_overflow,p43_unreadable);
 for(int j=0;j<p43_count;j++){p43_row*r=&p43_rows[j];fprintf(f,"%s{\"pc\":%u,\"cr3\":%u,\"teb\":%u,\"cpl\":%u,\"kind\":%u,\"phase\":%u,\"bytes\":\"",j?",":"",r->pc,r->dir,r->teb,r->cpl,r->kind,r->phase);for(uint32_t n=0;n<r->n;n++)fprintf(f,"%02x",r->bytes[n]);fprintf(f,"\",\"attempts\":%" PRIu64 ",\"UD\":%" PRIu64 ",\"opcode_debit\":%" PRIu64 ",\"user_returns\":%" PRIu64 ",\"inclusive_return_ticks\":%" PRIu64 ",\"first\":%" PRIu64 ",\"last\":%" PRIu64 ",\"pending\":%u}",r->attempts,r->uds,r->dispatch_cycles,r->returns,r->return_ticks,r->first,r->last,r->pending);}
 fprintf(f,"],\"end_epoch\":%" PRIu64 "}\n",ep);fclose(f);}
